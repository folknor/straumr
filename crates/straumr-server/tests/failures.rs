//! Whose failure it was, as the handler, a layer, the client and the receiver
//! of the events see it.
#![cfg(all(
    feature = "web",
    feature = "tokio",
    feature = "json",
    feature = "form",
    feature = "multipart"
))]
use futures_lite::future::block_on;
use std::{
    collections::HashMap,
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll},
    thread,
    time::{Duration, Instant},
};
use straumr_http_core::{ServerConn, ServerEvent};
use straumr_server::{
    BodyError, BodyLimit, Cancelled, ConnectionError, EventSink, FailureCause, FinalStatus, Format,
    ListenerEvent, Method, OwnedRequestHead, Phase, Response, UploadLimit,
    blocking::{self, Decision, Stream},
    web::{self, App, BodyFilter, Config, ContextInfo, Reply, Request, multipart::Limits, runtime},
};
use straumr_test_support::{AskedClock, Peer};

mod lifecycle;
use lifecycle::{End, split, without_the_end};

const TIME: Duration = Duration::from_secs(10);
const SHORT: Duration = Duration::from_millis(150);

fn ok() -> Response {
    Response::new(FinalStatus::OK)
}

/// Serve on threads or on Tokio until `client` is done, with the events.
fn serve<T: Send + 'static>(
    tokio: bool,
    app: App,
    config: impl FnOnce(&mut Config),
    client: impl FnOnce(SocketAddr) -> T + Send + 'static,
) -> (T, Vec<ListenerEvent>) {
    let (tx, events) = mpsc::sync_channel(64);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let done = if tokio {
        let mut server = runtime::Server::new(app).with_events(tx);
        config(&mut server.config);
        listener.set_nonblocking(true).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let client = tokio::task::spawn_blocking(move || {
                let done = client(addr);
                stop.send(()).unwrap();
                done
            });
            server
                .tcp(listener, async { stopped.await.unwrap() })
                .await
                .unwrap();
            client.await.unwrap()
        })
    } else {
        let mut server = web::blocking::Server::new(app)
            .tcp(listener)
            .with_events(tx);
        config(&mut server.config);
        let stop = server.shutdown_handle();
        let serving = thread::spawn(move || server.serve());
        let done = client(addr);
        stop.shutdown();
        assert_eq!(serving.join().unwrap().unwrap(), 0);
        done
    };
    // It ends, so the channel is closed.
    (done, without_the_end(events))
}

fn connect(addr: SocketAddr) -> Peer {
    Peer::connect(addr, TIME)
}
fn ask(addr: SocketAddr, wire: &[u8], stay: bool) -> String {
    let mut peer = connect(addr);
    peer.write_all(wire).unwrap();
    if !stay {
        peer.shutdown(Shutdown::Write).unwrap();
    }
    let mut out = Vec::new();
    if let Err(error) = peer.read_to_end(&mut out) {
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
    }
    String::from_utf8(out).unwrap()
}
fn failures(events: Vec<ListenerEvent>) -> Vec<(Phase, FailureCause, io::Error)> {
    let failure = |event| match event {
        ListenerEvent::Failure {
            phase,
            cause,
            error,
            ..
        } => (phase, cause, error),
        other => panic!("{other:?}"),
    };
    events.into_iter().map(failure).collect()
}

/// What a layer saw: the status, how the upload failed, the handler's error.
type Seen = (u16, Option<BodyError>, Option<ErrorKind>);

const GET: &str = "GET /ok HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
/// The cap of every handler that reads.
const CAP: u64 = 256;

/// `json`, `form` and `multipart`, sync and async, and what a layer sees.
fn formats(seen: mpsc::Sender<Seen>) -> App {
    let mut app = App::default();
    app.layer(move |req, next| {
        let seen = seen.clone();
        async move {
            let reply = next.run(req).await;
            if reply.response().status() != 200 {
                let error = reply.error().map(io::Error::kind);
                let status = reply.response().status().as_u16();
                seen.send((status, reply.upload_failure().cloned(), error))
                    .unwrap();
            }
            reply
        }
    });
    type Fields = HashMap<String, String>;
    app.route(Method::GET, "/ok", BodyLimit(0), |_| async { ok() });
    app.route(
        Method::POST,
        "/json",
        BodyLimit(1 << 20),
        |mut req| async move {
            let fields: Fields = req.json(BodyLimit(CAP)).await?;
            Ok::<_, BodyError>(ok().body(fields.len().to_string().into_bytes()))
        },
    );
    app.blocking_route(Method::POST, "/sync-json", BodyLimit(1 << 20), |mut req| {
        let fields: Fields = req.json_blocking(BodyLimit(CAP))?;
        io::Result::Ok(ok().body(fields.len().to_string().into_bytes()))
    });
    // Any bytes are a form of some kind, so this one asks for more.
    type Numbers = HashMap<String, u32>;
    app.route(
        Method::POST,
        "/form",
        BodyLimit(1 << 20),
        |mut req| async move {
            let fields: Numbers = req.form(BodyLimit(CAP)).await?;
            io::Result::Ok(ok().body(fields.len().to_string().into_bytes()))
        },
    );
    app.blocking_route(Method::POST, "/sync-form", BodyLimit(1 << 20), |mut req| {
        let fields: Numbers = req.form_blocking(BodyLimit(CAP))?;
        Ok::<_, BodyError>(ok().body(fields.len().to_string().into_bytes()))
    });
    let limits = Limits {
        total: CAP,
        ..Limits::default()
    };
    app.route(
        Method::POST,
        "/multipart",
        BodyLimit(1 << 20),
        move |mut req| async move {
            let mut form = req.multipart(limits)?;
            while form.next().await?.is_some() {}
            Ok::<_, BodyError>(ok())
        },
    );
    app.blocking_route(
        Method::POST,
        "/sync-multipart",
        BodyLimit(1 << 20),
        move |mut req| {
            let mut form = req.multipart(limits)?;
            while form.next_blocking()?.is_some() {}
            io::Result::Ok(ok())
        },
    );
    // Its kind says nothing about the client.
    app.route(Method::POST, "/own", BodyLimit(1 << 20), |req| async {
        req.body.collect(BodyLimit(CAP)).await?;
        Err::<Response, _>(io::Error::new(ErrorKind::InvalidData, "a broken database"))
    });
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
    let thread = BodyError::NoThread(Arc::new(io::Error::other("no thread")));
    for (error, status) in [
        (BodyError::TooLarge, 413),
        (BodyError::Unavailable, 500),
        (thread, 503),
    ] {
        let wrapped = io::Error::from(error.clone());
        for reply in [Reply::from(error), Reply::from(wrapped)] {
            assert_eq!(reply.response().status(), status);
            assert_eq!(
                BodyError::of(reply.error().unwrap()).unwrap().status(),
                status
            );
        }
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
    for tokio in [false, true] {
        for path in paths {
            let run = |wire: Vec<u8>, stay: bool| {
                let (tx, seen) = mpsc::channel();
                let set = move |config: &mut Config| {
                    if stay {
                        config.upload_timeout = SHORT;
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
                "json" => Format::Json,
                "form" => Format::Form,
                _ => Format::Multipart,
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
                matches!(seen, Some((400, Some(BodyError::Malformed(_)), _))),
                "{at}"
            );
            let malformed = |cause| matches!(cause, FailureCause::Malformed(_));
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
            let progress = BodyError::Timeout(UploadLimit::Progress);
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

fn head(line: &str) -> OwnedRequestHead {
    let mut conn = ServerConn::new();
    let wire = format!("{line} HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n");
    assert_eq!(conn.feed(wire.as_bytes()), wire.len());
    let ServerEvent::Request(head) = conn.poll().unwrap() else {
        panic!("request")
    };
    head.to_owned()
}
fn uploads(answer: fn(BodyError) -> Reply) -> App {
    let mut app = App::default();
    app.route(Method::POST, "/", BodyLimit(9), move |mut req| async move {
        let mut out = Vec::new();
        // As an adapter would: the error is an ordinary one then.
        let read = futures_lite::AsyncReadExt::read_to_end(&mut req.body, &mut out).await;
        match read {
            Ok(_) => ok().into(),
            Err(error) => {
                let body = BodyError::of(&error).expect("the body's own");
                // It says so again.
                let again = req.body.collect(BodyLimit(1)).await.unwrap_err();
                assert_eq!(again.to_string(), body.to_string());
                answer(again)
            }
        }
    });
    app
}
/// Ten bytes to a route that takes nine.
const TOO_MUCH: &[u8] =
    b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n";

struct Tail(io::Result<&'static [u8]>, Arc<AtomicUsize>);
impl BodyFilter for Tail {
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        out.extend_from_slice(data);
        Ok(())
    }
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.1.fetch_add(1, Ordering::SeqCst);
        out.extend_from_slice(std::mem::replace(&mut self.0, Ok(b""))?);
        Ok(())
    }
}

/// Whatever the handler makes of it, the layers see what the client gets.
#[test]
fn a_layer_sees_the_status_that_goes_out() {
    type Answer = fn(BodyError) -> Reply;
    let answers: [(Answer, u16); 4] = [
        // Swallowed, passed on, answered on purpose, and an error of its own.
        (|_| ok().into(), 413),
        (Reply::from, 413),
        (|_| Response::new(FinalStatus::CONFLICT).into(), 409),
        (|_| io::Error::from(ErrorKind::NotFound).into(), 413),
    ];
    for (answer, status) in answers {
        let mut app = uploads(answer);
        let (tx, seen) = mpsc::channel();
        for layer in ["outer", "inner"] {
            let tx = tx.clone();
            app.layer(move |req, next| {
                let tx = tx.clone();
                async move {
                    let reply = next.run(req).await;
                    let large = matches!(reply.upload_failure(), Some(BodyError::TooLarge));
                    tx.send((reply.response().status().as_u16(), large))
                        .unwrap();
                    // It is not lost when the next one looks at it.
                    reply.header("x-layer", layer)
                }
            });
        }
        let out = block_on(app.exchange(TOO_MUCH, Config::default())).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with(&format!("HTTP/1.1 {status} ")), "{out}");
        assert!(
            out.contains("x-layer: inner") && out.contains("x-layer: outer"),
            "{out}"
        );
        assert!(out.contains("connection: close"), "{out}");
        let seen: Vec<_> = seen.try_iter().collect();
        assert_eq!(seen, [(status, true); 2]);
    }
}

/// The answer to one failed upload is not the answer to another.
#[test]
fn an_upload_answers_for_itself_alone() {
    // Whether the client's upload fails, and the size of the layer's: one byte
    // is fine, two fail when read, and ten are too many for the route.
    for (outer, size, status) in [
        (true, 1, 400),
        (true, 2, 400),
        (true, 10, 400),
        (false, 1, 200),
        (false, 2, 409),
        (false, 10, 409),
    ] {
        let inner = size > 1;
        // The layer's request gets a 413, and the client a 400.
        let mut app = App::default();
        app.route(Method::POST, "/", BodyLimit(9), |req| async {
            match req.body.collect(BodyLimit(1)).await {
                Ok(_) => Ok(ok()),
                Err(_) => Err(io::Error::other("the handler's")),
            }
        });
        let (tx, seen) = mpsc::channel();
        // Further out, it sees the upload of the client.
        let looks = tx.clone();
        app.layer(move |req, next| {
            let tx = looks.clone();
            async move {
                let reply = next.run(req).await;
                tx.send(reply.upload_failure().is_some()).unwrap();
                reply
            }
        });
        app.layer(move |mut req, next| {
            let tx = tx.clone();
            async move {
                let mut out = Vec::new();
                let read = futures_lite::AsyncReadExt::read_to_end(&mut req.body, &mut out);
                assert_eq!(read.await.is_err(), outer);
                let data = vec![0; size];
                let reply = next.run(Request::new(head("POST /"), data)).await;
                tx.send(reply.upload_failure().is_some()).unwrap();
                assert_eq!(reply.response().status() == 413, inner);
                if inner && !outer {
                    // What this layer makes of it is its own affair.
                    return Response::new(FinalStatus::CONFLICT).into();
                }
                reply
            }
        });
        let wire = if outer {
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n".to_vec()
        } else {
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx".to_vec()
        };
        let out = block_on(app.exchange(&wire, Config::default())).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with(&format!("HTTP/1.1 {status} ")), "{out}");
        assert_eq!(out.contains("connection: close"), outer, "{out}");
        // The inner layer first. A body that is refused has not failed.
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), [size == 2, outer]);
    }
}

/// A filter that comes on top of a settled answer runs once and ahead of the
/// head, and what was wrong before it stays known.
#[test]
fn a_filter_around_a_settled_answer_is_done_before_the_head() {
    for fails in [false, true] {
        let mut app = uploads(|_| io::Error::from(ErrorKind::NotFound).into());
        let ran = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&ran);
        let (tx, seen) = mpsc::channel();
        app.layer(move |req, next| {
            let tx = tx.clone();
            async move {
                let reply = next.run(req).await;
                tx.send((
                    reply.error().map(io::Error::kind),
                    reply.response().body_bytes().map(<[u8]>::to_vec),
                ))
                .unwrap();
                reply
            }
        });
        app.layer(move |req, next| {
            let tail = if fails {
                Err(ErrorKind::InvalidData.into())
            } else {
                Ok(&b"tail"[..])
            };
            let tail = Tail(tail, Arc::clone(&count));
            async move { next.run(req).await.filter_body(tail) }
        });
        let (tx, events) = mpsc::sync_channel(8);
        let wire = Memory::new(TOO_MUCH);
        let out = Arc::clone(&wire.out);
        let info = ContextInfo::default();
        web::serve_connection(wire, &app, Config::default(), info, EventSink::new(tx)).unwrap();
        let out = String::from_utf8(out.lock().unwrap().concat()).unwrap();
        assert!(out.starts_with("HTTP/1.1 413 "), "{out}");
        assert_eq!(out.ends_with("\r\n\r\ntail"), !fails, "{out}");
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        let (error, body) = seen.recv().unwrap();
        assert_eq!(error, Some(ErrorKind::NotFound), "the handler's came first");
        assert_eq!(body.unwrap(), if fails { &b""[..] } else { b"tail" });
        let failed: Vec<_> = failures(events.iter().collect())
            .into_iter()
            .map(|(phase, cause, error)| (phase, cause, error.kind()))
            .collect();
        let own = FailureCause::Application;
        let mut expected = vec![
            (Phase::Handler, own, ErrorKind::NotFound),
            (Phase::Body, FailureCause::Limit, ErrorKind::InvalidData),
        ];
        if fails {
            expected.push((Phase::Response, own, ErrorKind::InvalidData));
        }
        assert_eq!(failed, expected);
    }
}

/// The deadline decides the reply, and the upload has failed nevertheless.
#[test]
fn a_late_timeout_and_a_failed_upload_are_both_known() {
    let mut app = App::default();
    let (tx, seen) = mpsc::channel();
    app.layer(move |req, next| {
        let tx = tx.clone();
        async move {
            let reply = next.run(req).await;
            let large = matches!(reply.upload_failure(), Some(BodyError::TooLarge));
            tx.send((reply.timed_out(), large, reply.response().status().as_u16()))
                .unwrap();
            reply
        }
    });
    app.request_timeout(SHORT);
    app.route(Method::POST, "/", BodyLimit(9), |req| async {
        assert!(req.body.collect(BodyLimit(9)).await.is_err());
        std::future::pending::<Response>().await
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let out = rt
        .block_on(app.exchange(TOO_MUCH, Config::default()))
        .unwrap();
    assert!(out.starts_with(b"HTTP/1.1 503 "));
    assert_eq!(seen.recv().unwrap(), (true, true, 503));
}

/// It never says anything.
struct Silent;
impl futures_lite::AsyncRead for Silent {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut [u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Pending
    }
}

/// The kinds are those of a socket, and the client has done nothing wrong.
#[test]
fn a_source_that_fails_is_the_applications() {
    fn writer(end: fn() -> io::Result<()>, len: Option<u64>) -> Reply {
        Reply::writer(ok(), len, move |out| {
            out.write_all(b"abc")?;
            out.flush()?;
            end()
        })
    }
    type Made = fn() -> Reply;
    let cases: [(Made, Phase, ErrorKind); 10] = [
        // As it may have kept one of another request.
        (
            || writer(|| Err(BodyError::TooLarge.into()), None),
            Phase::Response,
            ErrorKind::InvalidData,
        ),
        // Ahead of the head, and none of this is about the connection.
        (
            || {
                Reply::writer(ok(), Some(0), |_| {
                    let gone = Cancelled::Forced.into();
                    Err(BodyError::Io(Arc::new(gone)).into())
                })
            },
            Phase::Response,
            ErrorKind::ConnectionAborted,
        ),
        (
            || {
                Reply::writer(ok(), Some(0), |out| {
                    // Kept past the end of the producer.
                    let error = out.write_all(b"x").unwrap_err();
                    std::mem::forget(error);
                    Ok(())
                })
            },
            Phase::Response,
            ErrorKind::Other,
        ),
        (
            || writer(|| Err(ErrorKind::ConnectionReset.into()), None),
            Phase::Response,
            ErrorKind::ConnectionReset,
        ),
        (
            || writer(|| Err(ErrorKind::TimedOut.into()), None),
            Phase::Response,
            ErrorKind::TimedOut,
        ),
        // One more was promised.
        (
            || writer(|| Ok(()), Some(4)),
            Phase::Response,
            ErrorKind::Other,
        ),
        (
            || {
                let cut = futures_lite::io::Cursor::new(b"abc");
                Reply::stream(ok(), Some(4), cut)
            },
            Phase::Response,
            ErrorKind::Other,
        ),
        (
            || Reply::stream(ok(), None, Silent),
            Phase::Response,
            ErrorKind::TimedOut,
        ),
        (
            || ok().header("bad name", "x").into(),
            Phase::Response,
            ErrorKind::InvalidInput,
        ),
        (
            || io::Error::from(ErrorKind::BrokenPipe).into(),
            Phase::Handler,
            ErrorKind::BrokenPipe,
        ),
    ];
    for tokio in [false, true] {
        for (nth, (reply, phase, kind)) in cases.into_iter().enumerate() {
            let mut app = App::default();
            app.route(
                Method::GET,
                "/ok",
                BodyLimit(0),
                move |_| async move { reply() },
            );
            let set = |config: &mut Config| config.silence = SHORT;
            let (out, events) = serve(tokio, app, set, |addr| ask(addr, GET.as_bytes(), false));
            let failed = failures(events);
            let at = format!("{nth} tokio={tokio}");
            assert!(out.starts_with("HTTP/1.1 "), "{at}: {out}");
            if nth == 1 || nth == 2 {
                assert!(out.starts_with("HTTP/1.1 500 "), "{at}: {out}");
            }
            if nth == 2 {
                let usage = failed[0].2.get_ref().unwrap();
                assert!(usage.is::<straumr_server::UsageError>(), "{at}");
            }
            assert_eq!(failed.len(), 1, "{at}");
            assert_eq!(failed[0].0, phase, "{at}");
            assert_eq!(failed[0].1, FailureCause::Application, "{at}");
            assert_eq!(failed[0].2.kind(), kind, "{at}");
        }
    }
}

/// A connection in memory that counts its writes and breaks after some.
struct Memory {
    input: Vec<u8>,
    out: Arc<Mutex<Vec<Vec<u8>>>>,
    breaks_after: usize,
}
impl Memory {
    fn new(input: &[u8]) -> Self {
        Self {
            input: input.to_vec(),
            out: Arc::default(),
            breaks_after: usize::MAX,
        }
    }
}
impl Stream for Memory {
    fn read_within(&mut self, buf: &mut [u8], _: Duration, _: Duration) -> io::Result<usize> {
        let n = buf.len().min(self.input.len());
        buf[..n].copy_from_slice(&self.input[..n]);
        self.input.drain(..n);
        Ok(n)
    }
    fn write_within(&mut self, data: &[u8], _: Duration) -> io::Result<usize> {
        let mut out = self
            .out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if out.len() == self.breaks_after {
            return Err(ErrorKind::ConnectionReset.into());
        }
        out.push(data.to_vec());
        Ok(data.len())
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
}

/// The client has left, whatever the producer makes of that. On the blocking
/// server it writes to the connection itself.
#[test]
fn a_producer_does_not_hide_that_the_client_left() {
    type Made = fn(io::Result<()>) -> io::Result<()>;
    let made: [Made; 3] = [
        |written| written,
        |_| Ok(()),
        |_| Err(io::Error::other("something else")),
    ];
    for filtered in [false, true] {
        for made in made {
            let mut app = App::default();
            app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| {
                let reply = Reply::writer(ok(), None, move |out| {
                    made((0..1 << 16).try_for_each(|_| out.write_all(&[b'x'; 1024])))
                });
                if filtered {
                    reply.filter_body(Tail(Ok(b""), Arc::default()))
                } else {
                    reply
                }
            });
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, events) = mpsc::sync_channel(8);
            let server = web::blocking::Server::new(app)
                .tcp(listener)
                .with_events(tx);
            let stop = server.shutdown_handle();
            let serving = thread::spawn(move || server.serve().unwrap());
            let mut peer = connect(addr);
            peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .unwrap();
            peer.read_exact(&mut [0; 9]).unwrap();
            // Unread data makes this a reset.
            drop(peer);
            let first = lifecycle::next(&events, TIME);
            let failed = failures(vec![first]);
            assert_eq!(
                (failed[0].0, failed[0].1),
                (Phase::Response, FailureCause::Transport)
            );
            assert!(matches!(
                failed[0].2.kind(),
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe | ErrorKind::ConnectionAborted
            ));
            stop.shutdown();
            assert_eq!(serving.join().unwrap(), 0);
            assert!(without_the_end(events).is_empty());
        }
    }
}

/// A driver of one connection hands its end over, and tells the rest.
#[test]
fn a_standalone_driver_says_what_it_answered_and_returns_what_it_could_not() {
    let wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        Err::<Response, _>(io::Error::other("test failure"))
    });
    let (tx, events) = mpsc::sync_channel(8);
    let sink = EventSink::new(tx);
    let mut stream = Memory::new(wire);
    stream.breaks_after = 1;
    let mut info = ContextInfo::default();
    (info.id, info.listener) = (7, 3);
    let ended = web::serve_connection(stream, &app, Config::default(), info, sink.clone());
    let ended: ConnectionError = ended.err().unwrap();
    assert_eq!(ended.phase, Phase::Response);
    assert_eq!(ended.cause, FailureCause::Transport);
    assert_eq!(io::Error::from(ended).kind(), ErrorKind::ConnectionReset);
    // Both requests were answered with a 500, though the second got none of it.
    for _ in 0..2 {
        assert!(matches!(
            events.try_recv().unwrap(),
            ListenerEvent::Failure {
                id: 7,
                listener: 3,
                phase: Phase::Handler,
                cause: FailureCause::Application,
                ..
            }
        ));
    }
    assert!(events.try_recv().is_err());

    let mut stream = Memory::new(b"GET /\xff");
    stream.breaks_after = 0;
    let config = blocking::Config::default();
    let handler = |_: &straumr_server::RequestHead<'_>| -> Decision { panic!("no request") };
    let info = blocking::ConnectionInfo {
        id: 19,
        listener: 4,
        peer: straumr_server::Peer::Unix,
    };
    let ended = blocking::serve_connection(stream, config, info, sink, handler).unwrap_err();
    assert_eq!(ended.phase, Phase::Response);
    let event = events.try_recv().unwrap();
    assert!(
        matches!(
            event,
            ListenerEvent::Failure {
                id: 19,
                listener: 4,
                peer: straumr_server::Peer::Unix,
                phase: Phase::Head,
                cause: FailureCause::Malformed(_),
                ..
            }
        ),
        "{event:?}"
    );
    // The last sink went with that.
    assert!(events.recv().is_err());
}

/// A receiver hears the end of the server, not of what an application keeps.
#[test]
fn nothing_an_application_keeps_holds_the_channel_open() {
    for tokio in [false, true] {
        let kept = Arc::new(Mutex::new(Vec::new()));
        let keep = Arc::clone(&kept);
        let mut app = App::default();
        app.route(Method::GET, "/ok", BodyLimit(0), move |req| {
            keep.lock().unwrap().push(req);
            async { ok() }
        });
        let (out, events) = serve(tokio, app, |_| {}, |addr| ask(addr, GET.as_bytes(), false));
        assert!(out.starts_with("HTTP/1.1 200 "), "{out}");
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(kept.lock().unwrap().len(), 1);
    }
}

/// Nobody waits for the worker any more, and it reports all the same.
#[test]
fn a_late_panic_of_a_worker_still_reaches_the_channel() {
    let (entered, running) = mpsc::channel();
    let (release, gate) = mpsc::channel::<()>();
    let gate = Arc::new(Mutex::new(gate));
    let mut app = App::default();
    app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| -> Response {
        entered.send(()).unwrap();
        gate.lock().unwrap().recv().unwrap();
        panic!("test handler panic")
    });
    let (tx, events) = mpsc::sync_channel(8);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        use tokio::io::AsyncWriteExt;
        let (mut peer, stream) = tokio::io::duplex(1024);
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let info = ContextInfo::default();
        let serving = tokio::spawn(async move {
            let config = Config::default();
            let done = runtime::serve_connection(stream, &app, config, info, EventSink::new(tx));
            done.await.map(drop)
        });
        while running.try_recv().is_err() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
    });
    assert!(events.try_recv().is_err());
    release.send(()).unwrap();
    assert!(matches!(
        events.recv_timeout(TIME).unwrap(),
        ListenerEvent::Panicked {
            phase: Phase::Handler,
            ..
        }
    ));
    let end = events.recv_timeout(TIME);
    assert!(matches!(end, Err(mpsc::RecvTimeoutError::Disconnected)));
}

/// The stream is elsewhere by then, with the slot, and nobody unwinds there.
#[test]
fn a_panic_of_an_upgrade_is_reported_wherever_its_stream_is() {
    for parked in [false, true] {
        let (lend, lent) = mpsc::channel();
        let mut app = App::default();
        app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| {
            let lend = lend.clone();
            let head = Response::switching_protocols("demo");
            if parked {
                Reply::session(head, move |up, _| {
                    lend.send(up.stream).unwrap();
                    Ok(|_: web::blocking::Event| panic!("test session panic"))
                })
            } else {
                Reply::takeover(head, move |up| {
                    lend.send(up.stream).unwrap();
                    panic!("test session panic")
                })
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, events) = mpsc::sync_channel(8);
        let server = web::blocking::Server::new(app)
            .tcp(listener)
            .with_events(tx);
        let stop = server.shutdown_handle();
        let serving = thread::spawn(move || server.serve().unwrap());
        let mut peer = connect(addr);
        peer.write_all(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n",
        )
        .unwrap();
        let stream = lent.recv_timeout(TIME).unwrap();
        assert!(matches!(
            lifecycle::next(&events, TIME),
            ListenerEvent::Panicked {
                id: 1..,
                phase: Phase::Upgrade,
                ..
            }
        ));
        drop(stream);
        stop.shutdown();
        assert_eq!(serving.join().unwrap(), 0);
        assert!(without_the_end(events).is_empty(), "reported twice");
    }
}

/// A request holds up the drain, and the receiver hears before it is over that
/// nobody is let in any more.
#[cfg(target_os = "linux")]
#[test]
fn a_fatal_accept_error_is_told_before_the_drain_ends() {
    for tokio in [false, true] {
        let (started, running) = mpsc::channel();
        let (finish, finished) = mpsc::channel::<()>();
        let finished = Mutex::new(finished);
        let mut app = App::default();
        app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| {
            started.send(()).unwrap();
            finished.lock().unwrap().recv_timeout(TIME).unwrap();
            ok()
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = listener.try_clone().unwrap();
        let (tx, events) = mpsc::sync_channel(8);
        let serving = thread::spawn(move || {
            if tokio {
                listener.set_nonblocking(true).unwrap();
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let mut server = runtime::Server::new(app).with_events(tx);
                    server.admission.drain_timeout = TIME;
                    server.tcp(listener, std::future::pending()).await
                })
            } else {
                let mut server = web::blocking::Server::new(app)
                    .tcp(listener)
                    .with_events(tx);
                server.admission.drain_timeout = TIME;
                server.serve().map(drop)
            }
        });
        let mut peer = connect(addr);
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .unwrap();
        running.recv_timeout(TIME).unwrap();
        // A listener that was shut down is none any more, and accepts nothing.
        socket2::SockRef::from(&handle)
            .shutdown(Shutdown::Both)
            .unwrap();
        let event = lifecycle::next(&events, TIME);
        assert!(
            matches!(
                event,
                ListenerEvent::AcceptFailed {
                    listener: 0,
                    kind: ErrorKind::InvalidInput,
                }
            ),
            "{event:?}"
        );
        assert!(!serving.is_finished());
        finish.send(()).unwrap();
        let ended = serving.join().unwrap().unwrap_err();
        assert_eq!(ended.kind(), ErrorKind::InvalidInput);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_broken_listener_leaves_the_others_serving() {
    for tokio in [false, true] {
        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), |_| async { ok() });
        let listeners = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
        let handles = [0, 1].map(|i: usize| listeners[i].try_clone().unwrap());
        let addr = listeners[1].local_addr().unwrap();
        let (tx, events) = mpsc::sync_channel(8);
        let serving = thread::spawn(move || {
            if tokio {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let listeners = listeners.map(|listener| {
                        listener.set_nonblocking(true).unwrap();
                        tokio::net::TcpListener::from_std(listener).unwrap()
                    });
                    let server = runtime::Server::new(app).with_events(tx);
                    server.tcp(listeners, std::future::pending()).await
                })
            } else {
                let [first, second] = listeners;
                let server = web::blocking::Server::new(app)
                    .tcp(first)
                    .tcp(second)
                    .with_events(tx);
                server.serve().map(drop)
            }
        });
        for (index, handle) in handles.iter().enumerate() {
            // Twice, so that the loop has turned with a listener retired.
            for _ in 0..2 {
                let mut peer = connect(addr);
                peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                    .unwrap();
                let mut reply = Vec::new();
                peer.read_to_end(&mut reply).unwrap();
                assert!(reply.starts_with(b"HTTP/1.1 200 "));
            }
            socket2::SockRef::from(handle)
                .shutdown(Shutdown::Both)
                .unwrap();
            let event = lifecycle::next(&events, TIME);
            assert!(
                matches!(event, ListenerEvent::AcceptFailed { listener, .. } if listener == index),
                "{event:?}"
            );
        }
        let ended = serving.join().unwrap().unwrap_err();
        let ended = ended
            .get_ref()
            .unwrap()
            .downcast_ref::<straumr_server::ListenerError>();
        assert_eq!(ended.unwrap().listener(), 1);
        assert!(without_the_end(events).is_empty(), "reported twice");
    }
}

/// A stop comes while the upload is waited for, and so does the end of the
/// connection's time.
#[test]
fn what_ends_an_upload_names_its_phase() {
    for (total, expected) in [
        (
            None,
            (Phase::Body, FailureCause::Cancelled(Cancelled::Forced)),
        ),
        (
            Some(SHORT),
            (
                Phase::Connection,
                FailureCause::Cancelled(Cancelled::ConnectionDeadline),
            ),
        ),
    ] {
        let upload = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = connect(listener.local_addr().unwrap());
        peer.write_all(upload).unwrap();
        let (tx, events) = mpsc::sync_channel(8);
        let (entered, reading) = mpsc::channel();
        let mut app = App::default();
        app.blocking_route(Method::POST, "/", BodyLimit(9), move |req| {
            entered.send(()).unwrap();
            req.body.blocking().collect(BodyLimit(9)).map(|_| ok())
        });
        let failed = if total.is_some() {
            // The standalone driver has nobody to stop it.
            let mut config = Config::default();
            config.transport.connection_timeout = total;
            let stream = blocking::Socket::new(listener.accept().unwrap().0).unwrap();
            let info = ContextInfo::default();
            let ended = web::serve_connection(stream, &app, config, info, EventSink::new(tx));
            let ended = ended.err().unwrap();
            reading.try_recv().expect("it was the upload that ended");
            (ended.phase, ended.cause)
        } else {
            let server = web::blocking::Server::new(app)
                .tcp(listener)
                .with_events(tx);
            let stop = server.shutdown_handle();
            let serving = thread::spawn(move || server.serve().unwrap());
            reading.recv_timeout(TIME).unwrap();
            thread::sleep(SHORT);
            stop.abort();
            serving.join().unwrap();
            let (failed, end) = split(events.iter());
            assert_eq!(end, [End::Forced, End::Drained]);
            let failed = failures(failed);
            assert_eq!(failed.len(), 1, "{failed:?}");
            (failed[0].0, failed[0].1)
        };
        assert_eq!(failed, expected);
        let end = events.recv_timeout(TIME);
        assert!(matches!(end, Err(mpsc::RecvTimeoutError::Disconnected)));
    }
}

/// The inner app knows nothing of the connection, and the layer starts its
/// body before a driver has seen it.
#[test]
fn a_body_of_an_inner_app_is_reported_for_the_connection() {
    let mut inner = App::default();
    let (entered, running) = mpsc::channel();
    // As much as the head of the request says there is.
    inner.route(Method::GET, "/ok", BodyLimit(9), move |_| {
        let entered = entered.clone();
        async move {
            Reply::writer(ok(), None, move |_| {
                entered.send(()).unwrap();
                panic!("test producer panic")
            })
        }
    });
    let inner = Arc::new(inner);
    let mut app = App::default();
    let (tx, kept) = mpsc::channel();
    app.layer(move |req, next| {
        let tx = tx.clone();
        async move {
            let reader = next.run(req).await.into_reader();
            tx.send(reader.map(|r| Box::new(r) as Box<dyn std::any::Any + Send>))
                .unwrap();
            ok()
        }
    });
    app.route(Method::GET, "/ok", BodyLimit(0), move |_| {
        let inner = Arc::clone(&inner);
        async move {
            let head = head("GET /ok");
            inner.call(Request::new(head, Vec::new())).await
        }
    });
    let (events, reports) = mpsc::sync_channel(8);
    let info = ContextInfo {
        id: 7,
        ..ContextInfo::default()
    };
    let wire = Memory::new(GET.as_bytes());
    web::serve_connection(wire, &app, Config::default(), info, EventSink::new(events)).unwrap();
    // Nobody would run it for a reader that has left.
    running.recv_timeout(TIME).unwrap();
    // The reader is told of the panic if it asks, and the channel if it goes.
    drop(kept.recv().unwrap());
    let event = reports.recv_timeout(TIME).unwrap();
    assert!(
        matches!(event, ListenerEvent::Panicked { id: 7, .. }),
        "{event:?}"
    );
    let end = reports.recv_timeout(TIME);
    assert!(matches!(end, Err(mpsc::RecvTimeoutError::Disconnected)));
}

/// The writes of a reply with this many bytes, on both servers.
fn writes(length: usize) -> [Vec<usize>; 2] {
    let body = vec![b'x'; length];
    let wire = Memory::new(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    let out = Arc::clone(&wire.out);
    let sizes = |out: &Mutex<Vec<Vec<u8>>>| {
        let out = out.lock().unwrap();
        let all = out.concat();
        let at = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(all.len() == at + 4 + length && all[at + 4..].iter().all(|b| *b == b'x'));
        out.iter().map(Vec::len).collect::<Vec<_>>()
    };
    let mut app = App::default();
    let reply = ok().body(body.clone());
    app.route(Method::GET, "/", BodyLimit(0), move |_| {
        let reply = reply.clone();
        async { reply }
    });
    let info = ContextInfo::default();
    web::serve_connection(wire, &app, Config::default(), info, EventSink::default()).unwrap();
    let web = sizes(&out);

    let wire = Memory::new(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    let out = Arc::clone(&wire.out);
    let config = blocking::Config::default();
    blocking::serve_connection(
        wire,
        config,
        blocking::ConnectionInfo::default(),
        EventSink::default(),
        |_| -> Decision { Decision::Respond(ok().body(body.clone())) },
    )
    .unwrap();
    [web, sizes(&out)]
}

/// A small one goes out with its head, and of a large one the odd bytes do.
#[test]
fn a_buffered_reply_takes_no_write_for_its_head_alone() {
    use straumr_server::BLOCK;
    for length in [0, 1, 1000, BLOCK - 400] {
        let [web, plain] = writes(length);
        assert_eq!((web.len(), plain.len()), (1, 1), "{length}");
    }
    let head = writes(10_000)[0][0] - 10_000;
    // Its length has as many digits in all of these.
    let [web, plain] = writes(BLOCK - head);
    assert_eq!((web, plain), (vec![BLOCK], vec![BLOCK]));
    let [web, plain] = writes(BLOCK - head + 1);
    assert_eq!(web, [head, BLOCK - head + 1]);
    assert_eq!(plain, [head, BLOCK - head + 1]);
    let [web, plain] = writes(BLOCK);
    assert_eq!((web, plain), (vec![head, BLOCK], vec![head, BLOCK]));
    let [web, plain] = writes(2 * BLOCK + 1);
    assert_eq!(web, [head + 1, BLOCK, BLOCK]);
    // It hands the stream all of the rest at once.
    assert_eq!(plain, [head, 2 * BLOCK + 1]);
}

/// Both listeners name TLS, and the reason is there.
#[cfg(feature = "tls")]
#[test]
fn a_refused_handshake_is_a_failure_of_tls() {
    use straumr_diagnostics::TlsFailure;
    use straumr_server::tls::{Acceptor, Identity, straumr_tls::tls};
    let acceptor = Acceptor::new(Identity::self_signed(&["localhost"]).unwrap()).unwrap();
    // No TLS at all, and a client that has left.
    let greetings: [(&[u8], FailureCause); 2] = [
        (
            b"GET / HTTP/1.1\r\n\r\n",
            FailureCause::Tls(TlsFailure::NotTls),
        ),
        (b"", FailureCause::Transport),
    ];
    for (greeting, cause) in greetings {
        for hooked in [None, Some(false), Some(true)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, events) = mpsc::sync_channel(8);
            let greet = move || {
                let mut peer = connect(addr);
                peer.write_all(greeting).unwrap();
                peer.shutdown(Shutdown::Write).unwrap();
                let _alert = peer.read_to_end(&mut Vec::new());
                let event = lifecycle::next(&events, TIME);
                failures(vec![event]).pop().unwrap()
            };
            let failed = if let Some(hooked) = hooked {
                listener.set_nonblocking(true).unwrap();
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let server = runtime::Server::new(App::default()).with_events(tx);
                    let (stop, stopped) = tokio::sync::oneshot::channel();
                    let client = tokio::task::spawn_blocking(move || {
                        let failed = greet();
                        stop.send(()).unwrap();
                        failed
                    });
                    let stopped = async { stopped.await.unwrap() };
                    let acceptor = acceptor.clone();
                    if hooked {
                        let accept = move |socket| {
                            let acceptor = acceptor.clone();
                            async move { Ok(acceptor.accept_async(socket).await?.0) }
                        };
                        let served = server.tcp_with(listener, stopped, accept);
                        served.await.unwrap();
                    } else {
                        server.tls(listener, acceptor, stopped).await.unwrap();
                    }
                    client.await.unwrap()
                })
            } else {
                let server = web::blocking::Server::new(App::default())
                    .tls(listener, acceptor.clone())
                    .with_events(tx);
                let stop = server.shutdown_handle();
                let serving = thread::spawn(move || server.serve().unwrap());
                let failed = greet();
                stop.shutdown();
                serving.join().unwrap();
                failed
            };
            assert_eq!(
                (failed.0, failed.1),
                (Phase::Handshake, cause),
                "{hooked:?}: {:?}",
                failed.2
            );
            if matches!(cause, FailureCause::Tls(_)) {
                assert!(tls::Error::of(&failed.2).is_some());
            }
        }
    }
}

#[cfg(feature = "tls")]
#[test]
fn an_identity_says_which_part_is_wrong() {
    use straumr_server::tls::{
        Identity, IdentityError, IdentityField,
        straumr_tls::x509::{Certificate, Time, Validity},
    };
    let (one, other) = (
        Identity::self_signed(&["localhost"]).unwrap(),
        Identity::self_signed(&["localhost"]).unwrap(),
    );
    let good = one.certificate_pem();
    let cut = other
        .certificate_pem()
        .replace("-----END CERTIFICATE-----", "");
    for (chain, field) in [
        (good.clone() + &cut, IdentityField::Certificate(1)),
        (good, IdentityField::PrivateKey),
        (cut, IdentityField::Certificate(0)),
    ] {
        let error = Identity::from_pem(&chain, "secret").err().unwrap();
        let found = IdentityError::of(&error).unwrap();
        assert_eq!(found.field(), field);
        assert!(std::error::Error::source(found).is_some());
        assert!(!format!("{found} {found:?}").contains("secret"));
    }

    // Each of these is a key that can be read.
    let pair = || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let validity = Validity::new(Time::from_unix(now - 60), Time::from_unix(now + 3600));
        let (cert, key) = Certificate::loopback_server(&validity, &["localhost"]).unwrap();
        (cert.to_der().to_vec(), key.to_pkcs8_der())
    };
    let ((leaf, key), (another, _)) = (pair(), pair());
    assert!(Identity::from_der(vec![leaf.clone()], &key).is_ok());
    for (chain, field) in [
        (Vec::new(), IdentityField::Certificate(0)),
        (
            vec![leaf.clone(), leaf.clone(), Vec::new()],
            IdentityField::Certificate(2),
        ),
        (
            vec![leaf.clone(), b"secret".to_vec()],
            IdentityField::Certificate(1),
        ),
        (vec![b"secret".to_vec()], IdentityField::Certificate(0)),
        (vec![another], IdentityField::LeafAndKey),
    ] {
        let error = Identity::from_der(chain, &key).err().unwrap();
        assert_eq!(IdentityError::of(&error).unwrap().field(), field);
    }
}

/// Events nobody has room for are counted, and hold up nobody.
#[test]
fn what_finds_no_room_is_counted_on_tokio_too() {
    let mut app = App::default();
    app.route(Method::GET, "/ok", BodyLimit(0), |_| async {
        Err::<Response, _>(io::Error::other("test failure"))
    });
    let (tx, events) = mpsc::sync_channel(1);
    let server = runtime::Server::new(app).with_events(tx);
    let stats = server.admission_stats();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let start = Instant::now();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::task::spawn_blocking(move || {
            for _ in 0..3 {
                ask(addr, GET.as_bytes(), false);
            }
        });
        let stop = async { client.await.unwrap() };
        server.tcp(listener, stop).await.unwrap();
    });
    assert!(start.elapsed() < TIME);
    // Three failures, and that the server stops and has drained.
    assert_eq!(stats.dropped_events(), 5);
    let told: Vec<_> = events.iter().collect();
    assert!(
        matches!(told[..], [ListenerEvent::Listening { .. }]),
        "{told:?}"
    );
}

/// The error of another connection, whose budget has run out.
fn spent() -> io::Error {
    let mut config = Config::default();
    config.transport.write_timeout = Duration::ZERO;
    let other = Memory::new(GET.as_bytes());
    let info = ContextInfo::default();
    let served = web::serve_connection(other, &App::default(), config, info, EventSink::default());
    served.err().unwrap().into()
}

/// A stream of the caller's that says nothing more after its input, or passes on what
/// another connection has said.
struct Relay {
    wire: Memory,
    fails: bool,
}
impl Relay {
    fn next(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.wire.input.is_empty() {
            return self.wire.read_within(buf, TIME, TIME);
        }
        Err(if self.fails {
            spent()
        } else {
            ErrorKind::WouldBlock.into()
        })
    }
}
impl Stream for Relay {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, _: Duration) -> io::Result<usize> {
        let read = self.next(buf);
        if matches!(&read, Err(error) if error.kind() == ErrorKind::WouldBlock) {
            thread::sleep(wait.min(SHORT));
        }
        read
    }
    fn write_within(&mut self, data: &[u8], left: Duration) -> io::Result<usize> {
        self.wire.write_within(data, left)
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
}
impl tokio::io::AsyncRead for Relay {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.next(buf.initialize_unfilled()) {
            // The driver's own timer comes back to it.
            Err(error) if error.kind() == ErrorKind::WouldBlock => Poll::Pending,
            read => {
                buf.advance(read?);
                Poll::Ready(Ok(()))
            }
        }
    }
}
impl tokio::io::AsyncWrite for Relay {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.wire.write_within(data, TIME))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A 408 is for a budget of the very connection. A stream that passes on the timeout of
/// another has failed.
#[test]
fn the_expired_budget_of_another_connection_is_a_failure_of_the_stream() {
    #[derive(Clone, Copy, Debug)]
    enum Driver {
        Plain,
        Web,
        Tokio,
    }
    let partial = [
        ("GET / HT", Phase::Head),
        (
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabc",
            Phase::Body,
        ),
    ];
    for driver in [Driver::Plain, Driver::Web, Driver::Tokio] {
        for (input, phase) in partial {
            for fails in [true, false] {
                let at = format!("{driver:?} {phase:?} fails={fails}");
                let wire = Memory::new(input.as_bytes());
                let out = Arc::clone(&wire.out);
                let relay = Relay { wire, fails };
                let mut config = Config::default();
                // No budget of this connection can be up if the stream fails.
                let budget = if fails { Duration::MAX } else { SHORT };
                config.exchange.head_timeouts.head = budget;
                config.upload_timeout = budget;
                config.transport.linger_timeout = Duration::ZERO;
                let mut app = App::default();
                app.route(Method::POST, "/", BodyLimit(9), |req| async {
                    req.body.collect(BodyLimit(9)).await.map(|_| ok())
                });
                let info = ContextInfo::default();
                let events = EventSink::default();
                let ended = match driver {
                    Driver::Plain => {
                        let config = blocking::Config {
                            exchange: config.exchange,
                            transport: config.transport,
                            body_timeout: budget,
                            ..blocking::Config::default()
                        };
                        blocking::serve_connection(
                            relay,
                            config,
                            blocking::ConnectionInfo::default(),
                            events,
                            |_| {
                                Decision::ReadBody(|body: Result<Vec<u8>, BodyError>| {
                                    body.map_or_else(|e| Response::new(e.status()), |_| ok())
                                })
                            },
                        )
                    }
                    Driver::Web => {
                        web::serve_connection(relay, &app, config, info, events).map(drop)
                    }
                    Driver::Tokio => tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(runtime::serve_connection(relay, &app, config, info, events))
                        .map(drop),
                };
                let out = String::from_utf8(out.lock().unwrap().concat()).unwrap();
                if fails {
                    assert_eq!(out, "", "{at}");
                    let ended = ended.unwrap_err();
                    // Of the client's side, as any timeout that a stream reports.
                    let told = (ended.phase, ended.cause, ended.error.kind());
                    let expected = (phase, FailureCause::Timeout, ErrorKind::TimedOut);
                    assert_eq!(told, expected, "{at}");
                } else {
                    assert!(out.starts_with("HTTP/1.1 408 "), "{at}: {out}");
                }
            }
        }
    }
}

/// What the hook and an upgraded session return is theirs, though the hook has
/// heard of a budget and the session of the end of the connection.
#[test]
fn the_callbacks_of_a_tokio_server_answer_for_themselves() {
    for hook in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), |_| async {
            Reply::takeover_tokio(Response::switching_protocols("demo"), |_| async {
                Err(Cancelled::ConnectionDeadline.into())
            })
        });
        let (tx, events) = mpsc::sync_channel(8);
        let server = runtime::Server::new(app).with_events(tx);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let client = tokio::task::spawn_blocking(move || {
                let wire =
                    "GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n";
                ask(addr, wire.as_bytes(), false)
            });
            let accept = move |socket| async move {
                if !hook {
                    return Ok(socket);
                }
                // The budget of something else it does meanwhile.
                Err(spent())
            };
            let stop = async { drop(client.await.unwrap()) };
            server.tcp_with(listener, stop, accept).await.unwrap();
        });
        let failed = failures(without_the_end(events));
        let expected = if hook {
            (Phase::Handshake, FailureCause::Application)
        } else {
            let over = FailureCause::Cancelled(Cancelled::ConnectionDeadline);
            (Phase::Connection, over)
        };
        assert_eq!(failed.len(), 1);
        assert_eq!((failed[0].0, failed[0].1), expected);
        assert_eq!(failed[0].2.kind(), ErrorKind::TimedOut);
    }
}

/// What still goes on when the drain time ends is reported as cut off, and so
/// is all of it if somebody drops the server. A connection that waits for a
/// request has lost nothing.
#[test]
fn a_tokio_server_says_what_it_has_cut_off() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for dropped in [false, true] {
        let (entered, mut running) = tokio::sync::mpsc::unbounded_channel();
        let handling = entered.clone();
        let mut app = App::default();
        app.route(Method::GET, "/ok", BodyLimit(0), |_| async { ok() });
        app.route(Method::GET, "/wait", BodyLimit(0), move |_| {
            let handling = handling.clone();
            async move {
                handling.send(()).unwrap();
                std::future::pending::<Response>().await
            }
        });
        app.route(Method::GET, "/up", BodyLimit(0), move |_| {
            let entered = entered.clone();
            async {
                let head = Response::switching_protocols("demo");
                Reply::takeover_tokio(head, |up| async move {
                    let _held = up;
                    entered.send(()).unwrap();
                    std::future::pending::<io::Result<()>>().await
                })
            }
        });
        let (tx, events) = mpsc::sync_channel(8);
        let mut server = runtime::Server::new(app).with_events(tx);
        server.admission.drain_timeout = SHORT;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let serving = tokio::spawn(server.tcp(listener, async move { stopped.await.unwrap() }));
            let mut peers = Vec::new();
            for request in [
                "GET /ok HTTP/1.1\r\nHost: a\r\n\r\n",
                "GET /wait HTTP/1.1\r\nHost: a\r\n\r\n",
                "GET /up HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n",
            ] {
                let mut peer = tokio::net::TcpStream::connect(addr).await.unwrap();
                peer.write_all(request.as_bytes()).await.unwrap();
                if peers.is_empty() {
                    let mut status = [0; 12];
                    peer.read_exact(&mut status).await.unwrap();
                    assert_eq!(&status, b"HTTP/1.1 200");
                } else {
                    running.recv().await.unwrap();
                }
                peers.push(peer);
            }
            if dropped {
                serving.abort();
                assert!(serving.await.unwrap_err().is_cancelled());
            } else {
                stop.send(()).unwrap();
                serving.await.unwrap().unwrap();
            }
        });
        // It drops the tasks that nobody has waited for.
        drop(rt);
        let (failed, end) = split(events);
        let expected: &[End] = if dropped {
            &[End::Forced]
        } else {
            &[End::Stopping, End::Forced, End::Drained]
        };
        assert_eq!(end, expected);
        let failed = failures(failed);
        assert_eq!(failed.len(), 2, "{failed:?}");
        let reason = if dropped {
            Cancelled::Forced
        } else {
            Cancelled::DrainExpired
        };
        for phase in [Phase::Handler, Phase::Upgrade] {
            let (_, cause, error) = failed.iter().find(|(at, ..)| *at == phase).unwrap();
            assert_eq!(*cause, FailureCause::Cancelled(reason));
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
        }
    }
}

/// Also one that drains already. It has not drained then, and does not say so.
#[test]
fn a_tokio_server_that_is_dropped_says_that_it_ends() {
    for draining in [false, true] {
        let (entered, mut running) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), move |_| {
            entered.send(()).unwrap();
            std::future::pending::<Response>()
        });
        let (tx, events) = mpsc::sync_channel(8);
        let mut server = runtime::Server::new(app).with_events(tx);
        server.admission.drain_timeout = TIME;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let first = rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut peer = connect(listener.local_addr().unwrap());
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let stopped = async move { stopped.await.unwrap() };
            let serving = tokio::spawn(server.tcp(listener, stopped));
            peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .unwrap();
            running.recv().await.unwrap();
            let mut first = None;
            if draining {
                stop.send(()).unwrap();
                while first.is_none() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    first = events.try_recv().ok();
                }
            }
            serving.abort();
            assert!(serving.await.unwrap_err().is_cancelled());
            first
        });
        drop(rt);
        let (rest, end) = split(first.into_iter().chain(events));
        let expected: &[End] = if draining {
            &[End::Stopping, End::Forced]
        } else {
            &[End::Forced]
        };
        assert_eq!(end, expected);
        assert_eq!(failures(rest).len(), 1);
    }
}

/// How far an upload has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    /// The request is there.
    Begun,
    /// The server waits for more of the body, or is about to panic over it.
    Reads,
    /// It waits for the peer to take the interim response.
    Writes,
    /// The handler is where the test wants it.
    Handler,
}
/// Told by the stream and the handlers of one connection.
#[derive(Clone)]
struct Marks {
    seen: tokio::sync::mpsc::UnboundedSender<Mark>,
    begun: Arc<AtomicBool>,
    /// For a handler that goes on once the server waits for the body.
    reads: Arc<tokio::sync::Notify>,
}
impl Marks {
    fn new() -> (Self, tokio::sync::mpsc::UnboundedReceiver<Mark>) {
        let (seen, marks) = tokio::sync::mpsc::unbounded_channel();
        let marker = Self {
            seen,
            begun: Arc::default(),
            reads: Arc::default(),
        };
        (marker, marks)
    }
    fn mark(&self, mark: Mark) {
        // The test may have seen enough.
        let _enough = self.seen.send(mark);
        match mark {
            Mark::Begun => self.begun.store(true, Ordering::Relaxed),
            Mark::Reads => self.reads.notify_one(),
            Mark::Writes | Mark::Handler => {}
        }
    }
}

/// What the stream of a [`Marked`] does once the request is there.
#[derive(Clone, Copy, Debug)]
enum Fault {
    None,
    /// No write of it is ever done.
    Write,
    /// A read panics.
    Read,
}
struct Marked {
    socket: tokio::net::TcpStream,
    fault: Fault,
    marks: Marks,
}
impl tokio::io::AsyncRead for Marked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let begun = self.marks.begun.load(Ordering::Relaxed);
        if begun && matches!(self.fault, Fault::Read) {
            self.marks.mark(Mark::Reads);
            panic!("test transport panic");
        }
        let read = Pin::new(&mut self.socket).poll_read(cx, buf);
        if begun && read.is_pending() {
            self.marks.mark(Mark::Reads);
        }
        read
    }
}
impl tokio::io::AsyncWrite for Marked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.fault, Fault::Write) {
            self.marks.mark(Mark::Writes);
            return Poll::Pending;
        }
        Pin::new(&mut self.socket).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

/// Handlers that never get the 9 bytes they are promised.
fn waiting(marks: &Marks) -> App {
    use futures_lite::{AsyncReadExt, future};
    let mut app = App::default();
    let begun = marks.clone();
    app.layer(move |req, next| {
        begun.mark(Mark::Begun);
        next.run(req)
    });
    app.route(Method::POST, "/async", BodyLimit(9), |req| async {
        req.body.collect(BodyLimit(9)).await.map(|_| ok())
    });
    app.blocking_route(Method::POST, "/sync", BodyLimit(9), |req| {
        req.body.blocking().collect(BodyLimit(9)).map(|_| ok())
    });
    // It has got what it asked for, and asks for no more.
    let own = marks.clone();
    app.route(Method::POST, "/work", BodyLimit(9), move |mut req| {
        let own = own.clone();
        async move {
            req.body.read_exact(&mut [0; 4]).await.unwrap();
            own.mark(Mark::Handler);
            future::pending::<Response>().await
        }
    });
    // It lets go of the body while the server waits for what it asked for.
    let own = marks.clone();
    app.route(Method::POST, "/drop", BodyLimit(9), move |mut req| {
        let own = own.clone();
        async move {
            assert!(
                future::poll_once(req.body.read(&mut [0; 9]))
                    .await
                    .is_none()
            );
            own.reads.notified().await;
            drop(req);
            own.mark(Mark::Handler);
            future::pending::<Response>().await
        }
    });
    let own = marks.clone();
    app.route(Method::POST, "/panic", BodyLimit(9), move |req| {
        let own = own.clone();
        async move {
            let read = async {
                drop(req.body.collect(BodyLimit(9)).await);
                ok()
            };
            let panics = async {
                own.reads.notified().await;
                own.mark(Mark::Handler);
                panic!("test handler panic")
            };
            future::or(read, panics).await
        }
    });
    app
}

/// Both servers name the wait that the drain time has cut off, and a Tokio
/// server that is dropped does as well.
#[test]
fn an_upload_that_is_cut_off_names_what_was_waited_for() {
    const EXPECT: &str = "Expect: 100-continue\r\n";
    let head = |path: &str, field: &str| {
        format!("POST {path} HTTP/1.1\r\nHost: a\r\n{field}Content-Length: 9\r\n\r\n")
    };
    // With a part of the body, that is sent once the server waits for it.
    let cases = [
        ("/async", "", "", Fault::None, Mark::Reads, Phase::Body),
        ("/async", EXPECT, "", Fault::None, Mark::Reads, Phase::Body),
        (
            "/async",
            EXPECT,
            "",
            Fault::Write,
            Mark::Writes,
            Phase::Continue,
        ),
        ("/sync", "", "", Fault::None, Mark::Reads, Phase::Body),
        (
            "/work",
            "",
            "abcd",
            Fault::None,
            Mark::Handler,
            Phase::Handler,
        ),
        ("/drop", "", "", Fault::None, Mark::Handler, Phase::Handler),
        ("/panic", "", "", Fault::None, Mark::Handler, Phase::Handler),
        ("/async", "", "", Fault::Read, Mark::Reads, Phase::Body),
    ];
    for (path, field, part, fault, last, expected) in cases {
        for dropped in [false, true] {
            let at = format!("{path} {field:?} {fault:?} dropped={dropped}");
            let (tx, events) = mpsc::sync_channel(8);
            let (marks, mut seen) = Marks::new();
            let mut server = runtime::Server::new(waiting(&marks)).with_events(tx);
            server.admission.drain_timeout = SHORT;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut peer = connect(listener.local_addr().unwrap());
                let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
                let accept = move |socket| {
                    let marks = marks.clone();
                    async move {
                        Ok(Marked {
                            socket,
                            fault,
                            marks,
                        })
                    }
                };
                let stopped = async move { stopped.await.unwrap() };
                let serving = tokio::spawn(server.tcp_with(listener, stopped, accept));
                let mut until = async |mark| {
                    let come = async { while seen.recv().await.unwrap() != mark {} };
                    let come = tokio::time::timeout(TIME, come).await;
                    come.unwrap_or_else(|_| panic!("{at}: no {mark:?}"));
                };
                peer.write_all(head(path, field).as_bytes()).unwrap();
                if !part.is_empty() {
                    until(Mark::Reads).await;
                    peer.write_all(part.as_bytes()).unwrap();
                }
                until(last).await;
                if dropped {
                    serving.abort();
                    assert!(serving.await.unwrap_err().is_cancelled());
                } else {
                    stop.send(()).unwrap();
                    serving.await.unwrap().unwrap();
                }
            });
            drop(rt);
            let (mut events, end) = split(events);
            assert_eq!(events.len(), 1, "{at}: {events:?}");
            let last = if dropped { End::Forced } else { End::Drained };
            assert_eq!(end.last(), Some(&last), "{at}");
            if let ListenerEvent::Panicked { phase, .. } = events[0] {
                assert!(path == "/panic" || matches!(fault, Fault::Read), "{at}");
                assert_eq!(phase, expected, "{at}");
                continue;
            }
            assert!(path != "/panic" && !matches!(fault, Fault::Read), "{at}");
            let (phase, cause, _) = failures(std::mem::take(&mut events)).remove(0);
            let reason = if dropped {
                Cancelled::Forced
            } else {
                Cancelled::DrainExpired
            };
            let expected = (expected, FailureCause::Cancelled(reason));
            assert_eq!((phase, cause), expected, "{at}");
        }
    }
    for path in ["/async", "/sync"] {
        let (tx, events) = mpsc::sync_channel(8);
        let (marks, mut seen) = Marks::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = connect(listener.local_addr().unwrap());
        let mut server = web::blocking::Server::new(waiting(&marks))
            .tcp(listener)
            .with_events(tx);
        server.admission.drain_timeout = SHORT;
        let stop = server.shutdown_handle();
        let serving = thread::spawn(move || server.serve().unwrap());
        peer.write_all(head(path, "").as_bytes()).unwrap();
        // A read that begins after the drain time fails like one that waits.
        assert_eq!(seen.blocking_recv(), Some(Mark::Begun));
        stop.shutdown();
        serving.join().unwrap();
        let failed = failures(without_the_end(events));
        assert_eq!(failed.len(), 1, "{path}: {failed:?}");
        assert_eq!(failed[0].0, Phase::Body, "{path}");
        let expected = FailureCause::Cancelled(Cancelled::DrainExpired);
        assert_eq!(failed[0].1, expected, "{path}");
    }
}

/// How a blocking server comes to cut off what is left.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cut {
    /// The drain time ends, and an abort comes after that.
    Expired,
    /// An abort comes while it drains.
    Aborted,
    /// The listener panics.
    Unwound,
}

/// The connection does not look before all that is over, so it cannot find the
/// end of the drain time by itself.
#[test]
fn a_blocking_server_says_why_it_has_cut_off_what_is_left() {
    std::thread_local! {
        static LISTENS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    static PANIC: AtomicBool = AtomicBool::new(false);
    let clock = AskedClock::new(|| {
        if LISTENS.get() && PANIC.swap(false, Ordering::SeqCst) {
            panic!("test clock panic");
        }
    });
    for (cut, web) in [Cut::Expired, Cut::Aborted, Cut::Unwound]
        .into_iter()
        .flat_map(|cut| [(cut, false), (cut, true)])
    {
        let at = format!("{cut:?} web={web}");
        let (entered, running) = mpsc::channel();
        let (release, held) = mpsc::channel::<()>();
        let held = Arc::new(Mutex::new(held));
        let (tx, events) = mpsc::sync_channel(8);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = connect(listener.local_addr().unwrap());
        let drain = if cut == Cut::Expired { SHORT } else { 6 * TIME };
        let hold = move || {
            entered.send(()).unwrap();
            held.lock().unwrap().recv_timeout(TIME).unwrap();
        };
        let (stop, serving) = if web {
            let mut app = App::default();
            app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| {
                let hold = hold.clone();
                Reply::takeover(Response::switching_protocols("demo"), move |mut up| {
                    hold();
                    up.stream.read(&mut [0; 8]).map(drop)
                })
            });
            let mut server = web::blocking::Server::new(app)
                .tcp(listener)
                .with_events(tx);
            server.admission.drain_timeout = drain;
            server.config.transport.clocks.monotonic = Some(clock.handle());
            let stop = server.shutdown_handle();
            let serving = thread::spawn(move || {
                LISTENS.set(true);
                server.serve().unwrap()
            });
            (stop, serving)
        } else {
            let mut config = blocking::Config::default();
            config.admission.drain_timeout = drain;
            config.transport.clocks.monotonic = Some(clock.handle());
            let server = blocking::Server::from_listener(listener, config).unwrap();
            let server = server.with_events(tx);
            let stop = server.shutdown_handle();
            let serving = thread::spawn(move || {
                LISTENS.set(true);
                let served = server.serve_with_context(move |_, _| {
                    let hold = hold.clone();
                    Decision::ReadBody(move |_, context: &blocking::Context<'_>| {
                        hold();
                        context.check().map(|()| ok())
                    })
                });
                served.unwrap()
            });
            (stop, serving)
        };
        peer.write_all(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n",
        )
        .unwrap();
        running.recv_timeout(TIME).expect(&at);
        PANIC.store(cut == Cut::Unwound, Ordering::SeqCst);
        stop.shutdown();
        if cut == Cut::Aborted {
            thread::sleep(SHORT);
            assert!(!serving.is_finished(), "{at}");
            stop.abort();
        }
        match serving.join() {
            Ok(left) => assert!(left == 1 && cut != Cut::Unwound, "{at}: {left}"),
            Err(panic) => {
                let said = panic.downcast_ref::<&str>();
                assert_eq!(said, Some(&"test clock panic"), "{at}");
            }
        }
        if cut == Cut::Expired {
            stop.abort();
        }
        release.send(()).unwrap();
        // The connection has the channel until it has ended as well.
        let (failed, end) = split(events);
        let expected: &[End] = if cut == Cut::Unwound {
            &[End::Stopping, End::Forced]
        } else {
            &[End::Stopping, End::Forced, End::Drained]
        };
        assert_eq!(end, expected, "{at}");
        let failed = failures(failed);
        assert_eq!(failed.len(), 1, "{at}: {failed:?}");
        let reason = if cut == Cut::Expired {
            Cancelled::DrainExpired
        } else {
            Cancelled::Forced
        };
        assert_eq!(failed[0].1, FailureCause::Cancelled(reason), "{at}");
        assert_eq!(stop.wait(TIME), 0, "{at}");
    }
}

/// The clock panics on the listener's thread, whatever asks it there, also while
/// that unwinds. Whoever is parked is none of that.
#[test]
fn a_listener_that_panics_takes_no_parked_session_along() {
    std::thread_local! {
        static LISTENS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    static PANIC: AtomicBool = AtomicBool::new(false);
    let clock = AskedClock::new(|| {
        let panics = LISTENS.get() && PANIC.load(Ordering::SeqCst);
        assert!(!panics, "test clock panic");
    });
    struct Gone(mpsc::Sender<bool>);
    impl Drop for Gone {
        fn drop(&mut self) {
            self.0.send(thread::panicking()).unwrap();
        }
    }
    let (gone, dropped) = mpsc::channel();
    let (opened, parks) = mpsc::channel();
    let (tx, events) = mpsc::sync_channel(8);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut app = App::default();
    app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| {
        let (gone, opened) = (gone.clone(), opened.clone());
        Reply::session(Response::switching_protocols("demo"), move |mut up, _| {
            let gone = Gone(gone);
            Ok(Box::new(move |_| {
                let _held = &gone;
                let read = up.stream.read(&mut [0; 8]);
                assert_eq!(read.unwrap_err().kind(), ErrorKind::WouldBlock);
                opened.send(()).unwrap();
                Ok(web::blocking::Next::Wait)
            }))
        })
    });
    let mut server = web::blocking::Server::new(app)
        .tcp(listener)
        .with_events(tx);
    server.config.transport.clocks.monotonic = Some(clock);
    let stop = server.shutdown_handle();
    let serving = thread::spawn(move || {
        LISTENS.set(true);
        server.serve()
    });
    let upgrade = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n";
    let peers: Vec<_> = (0..3)
        .map(|_| {
            let mut peer = connect(address);
            peer.write_all(upgrade).unwrap();
            parks.recv_timeout(TIME).unwrap();
            peer
        })
        .collect();
    // They have been called, and are about to be parked.
    thread::sleep(SHORT);
    PANIC.store(true, Ordering::SeqCst);
    // It wakes the listener, which asks for the time.
    let _another = connect(address);
    assert!(serving.join().is_err());
    assert_eq!(stop.wait(TIME), 0);
    let (told, end) = split(events.try_iter());
    assert_eq!(end, [End::Forced]);
    let mut told: Vec<_> = told
        .into_iter()
        .map(|event| match event {
            ListenerEvent::Failure { id, cause, .. } => (id, cause),
            other => panic!("{other:?}"),
        })
        .collect();
    told.sort_by_key(|(id, _)| *id);
    told.dedup_by_key(|(id, _)| *id);
    let forced = FailureCause::Cancelled(Cancelled::Forced);
    assert_eq!(
        told.iter().map(|(_, cause)| *cause).collect::<Vec<_>>(),
        [forced; 3]
    );
    assert_eq!(dropped.try_iter().collect::<Vec<_>>(), [false; 3]);
    drop(peers);
}
