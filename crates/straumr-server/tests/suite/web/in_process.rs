//! An app asked without a connection, by synchronous code that has nothing but
//! this crate for it.
use std::{
    io::{self, ErrorKind, Read, Write},
    sync::{Arc, atomic::AtomicUsize, atomic::Ordering, mpsc},
    thread,
};
use straumr_server::{
    BodyFraming, BodyLimit, FinalStatus, HttpRule, Limits, Method, Response, UsageError,
    web::{App, BodyFilter, NoWorker, Reply, Request},
};

fn ok() -> Response {
    Response::new(FinalStatus::OK)
}
fn get() -> Request {
    let request = Request::build(Method::GET, "/").header("host", "a");
    request.body("").unwrap()
}
fn write(reply: Reply) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reply.write_to(&mut out).map(|()| out)
}
fn pull(reply: Reply) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut reader = reply.into_blocking_reader()?;
    reader.read_to_end(&mut out).map(|_| out)
}

#[test]
fn a_built_request_declares_the_body_it_has() {
    let build = |method, body: &str| {
        let request = Request::build(method, "/a?b=c")
            .header("Host", "a")
            .header("x", "1")
            .header("X", "2");
        request.body(body).unwrap()
    };
    for (method, body, framing, declared) in [
        (Method::GET, "", BodyFraming::None, None),
        (Method::DELETE, "", BodyFraming::None, None),
        (Method::POST, "", BodyFraming::None, Some(0)),
        (Method::PUT, "", BodyFraming::None, Some(0)),
        (Method::PATCH, "", BodyFraming::None, Some(0)),
        (
            Method::GET,
            "abc",
            BodyFraming::Length(std::num::NonZeroU64::new(3).unwrap()),
            Some(3),
        ),
        (
            Method::POST,
            "abc",
            BodyFraming::Length(std::num::NonZeroU64::new(3).unwrap()),
            Some(3),
        ),
    ] {
        let request = build(method, body);
        let head = request.head();
        assert_eq!(head.body_size(), framing.into());
        assert_eq!(head.content_length(), declared);
        assert_eq!((head.path(), head.query()), ("/a", Some("b=c")));
        let values: Vec<_> = head.header_all("x").collect();
        assert_eq!(values, [b"1", b"2"]);
        let bytes = request.body().blocking().collect(BodyLimit(3)).unwrap();
        assert_eq!(bytes, body.as_bytes());
    }
}

#[test]
fn a_built_request_is_refused_for_what_a_server_refuses() {
    let refused = |rule| Some(UsageError::InvalidRequest(rule));
    let build = |method, target: &str, fields: &[(&str, &str)]| {
        let mut request = Request::build(method, target);
        for (name, value) in fields {
            request = request.header(name, value);
        }
        request.body("abc").err()
    };
    let host = ("host", "a");
    for target in [
        "/a b",
        "/a HTTP/1.1\r\nx: y\r\n\r\n",
        "/a HTTP/1.1\r\nx: y",
        "a",
        "*",
        "",
    ] {
        let error = build(Method::GET, target, &[host]);
        assert_eq!(error, refused(HttpRule::InvalidTarget), "{target}");
    }
    for (fields, error) in [
        (&[][..], refused(HttpRule::MissingHost)),
        (&[host, host], refused(HttpRule::InvalidHost)),
        (&[host, ("x", "1\r\ny: 2")], refused(HttpRule::BareCr)),
        (
            &[host, ("x: 1\r\ny", "2")],
            refused(HttpRule::InvalidHeaderName),
        ),
        (&[host, ("x", "\0")], refused(HttpRule::InvalidHeaderValue)),
        // They could tell a handler of another body.
        (
            &[host, ("Content-Length", "3")],
            Some(
                straumr_http_core::FieldRule::ReservedHeader
                    .at(straumr_http_core::FieldSection::Request.field(1)),
            ),
        ),
        (
            &[host, ("Transfer-Encoding", "chunked")],
            Some(
                straumr_http_core::FieldRule::ReservedHeader
                    .at(straumr_http_core::FieldSection::Request.field(1)),
            ),
        ),
        // What is left to the application is not refused.
        (
            &[
                host,
                ("connection", "upgrade"),
                ("upgrade", "websocket"),
                ("te", "trailers"),
            ],
            None,
        ),
    ] {
        assert_eq!(build(Method::POST, "/", fields), error, "{fields:?}");
    }
    let connect = build(Method::CONNECT, "a:443", &[host]);
    assert_eq!(connect, refused(HttpRule::ConnectBody));

    let long = "x".repeat(9000);
    let with = |limits: Option<Limits>| {
        let request = Request::build(Method::GET, "/")
            .header("host", "a")
            .header("x", &long);
        let request = match limits {
            Some(limits) => request.limits(limits),
            None => request,
        };
        request.body("").err()
    };
    let Some(UsageError::InvalidRequest(HttpRule::OverLimit(over))) = with(None) else {
        panic!("{:?}", with(None));
    };
    assert_eq!(over.limit(), straumr_server::LimitKind::FieldLine);
    let wide = Limits::new()
        .try_with_max_field_line(straumr_http_core::ByteCount(10_000))
        .unwrap();
    assert_eq!(with(Some(wide)), None);
}

/// The parser's default limit on a body is no limit of an app.
#[test]
fn the_length_of_a_built_request_is_up_to_the_route() {
    let mut app = App::default();
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(3 << 20),
        straumr_server::web::Handler::blocking(|req| {
            req.body()
                .blocking()
                .collect(BodyLimit(3 << 20))
                .map(|_| ok())
        }),
    );
    for (size, status) in [(3 << 20, 200), ((3 << 20) + 1, 413)] {
        let request = Request::build(Method::POST, "/").header("host", "a");
        let reply = app.call_blocking(request.body(vec![0; size]).unwrap());
        assert_eq!(reply.response().status(), status);
    }
}

#[test]
fn a_request_in_the_making_shows_no_values() {
    let request = Request::build(Method::GET, "/?key=secret").header("cookie", "secret");
    let text = format!("{request:?}");
    assert!(
        text.contains("cookie") && !text.contains("secret"),
        "{text}"
    );
}

/// Where the caller is, like the handler, though the app has no worker to give.
#[test]
fn a_synchronous_body_is_written_on_the_thread_that_asks() {
    struct Here(mpsc::Sender<thread::ThreadId>, bool);
    impl Read for Here {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let told = self.0.send(thread::current().id());
            told.map_err(io::Error::other)?;
            if std::mem::replace(&mut self.1, true) {
                return Ok(0);
            }
            buf[0] = b'x';
            Ok(1)
        }
    }
    for filtered in [false, true] {
        for reads in [false, true] {
            let (tx, seen) = mpsc::channel();
            let mut app = App::default();
            app.max_workers(0);
            app.routes.add(
                Method::GET,
                "/",
                BodyLimit(0),
                straumr_server::web::Handler::blocking(move |_| {
                    let mut here = Here(tx.clone(), false);
                    let reply = if reads {
                        Reply::reader(FinalStatus::OK, Some(1), here)
                    } else {
                        Reply::writer(FinalStatus::OK, Some(1), move |out| {
                            io::copy(&mut here, out).map(drop)
                        })
                    };
                    if filtered {
                        reply.filter_body(Same)
                    } else {
                        reply
                    }
                }),
            );
            assert_eq!(write(app.call_blocking(get())).unwrap(), b"x");
            assert!(seen.try_iter().all(|id| id == thread::current().id()));
            // Whoever pulls needs somebody else to push.
            let busy = pull(app.call_blocking(get())).unwrap_err();
            assert!(busy.get_ref().unwrap().is::<NoWorker>());
        }
    }
}
struct Same;
impl BodyFilter for Same {
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        out.extend_from_slice(data);
        Ok(())
    }
}

/// Says what the test wants to each write and flush, and then nothing but yes.
struct Moody {
    write: Option<ErrorKind>,
    flush: Option<ErrorKind>,
    got: Vec<u8>,
}
impl Write for Moody {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(kind) = self.write.take() {
            return Err(io::Error::new(kind, "test write"));
        }
        // One at a time, as a writer may.
        self.got.extend(data.first());
        Ok(data.len().min(1))
    }
    fn flush(&mut self) -> io::Result<()> {
        match self.flush.take() {
            Some(kind) => Err(io::Error::new(kind, "test flush")),
            None => Ok(()),
        }
    }
}
fn sources() -> [Reply; 5] {
    let bytes = || &b"abc"[..];
    [
        ok().body(bytes()).into(),
        Reply::from(ok().body(bytes())).filter_body(Same),
        Reply::stream(FinalStatus::OK, Some(3), bytes()),
        Reply::reader(FinalStatus::OK, Some(3), bytes()),
        Reply::writer(FinalStatus::OK, None, |out| out.write_all(b"abc")),
    ]
}
#[test]
fn a_failed_destination_ends_the_body() {
    for (kind, seen) in [
        (ErrorKind::Interrupted, None),
        (ErrorKind::WouldBlock, Some(ErrorKind::Other)),
        (ErrorKind::StorageFull, Some(ErrorKind::StorageFull)),
    ] {
        for flushes in [false, true] {
            for reply in sources() {
                let mut out = Moody {
                    write: (!flushes).then_some(kind),
                    flush: flushes.then_some(kind),
                    got: Vec::new(),
                };
                let done = reply.write_to(&mut out);
                assert_eq!(done.as_ref().err().map(io::Error::kind), seen);
                match done {
                    Ok(()) => assert_eq!(out.got, b"abc"),
                    Err(error) => assert!(error.to_string().starts_with("test ")),
                }
            }
        }
    }
    for reply in sources() {
        let mut full = [0; 2];
        let error = reply.write_to(&mut &mut full[..]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WriteZero);
    }
}

/// Also if the producer does not want to know. The way to put a cap on a body.
#[test]
fn a_destination_can_stop_an_endless_body() {
    struct Cap(usize);
    impl Write for Cap {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(data.len())
                .ok_or(ErrorKind::FileTooLarge)?;
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let told = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&told);
    let hides = Reply::writer(FinalStatus::OK, None, move |out| {
        while out.write_all(&[0; 999]).is_ok() {}
        assert!(out.flush().is_err());
        count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    });
    for reply in [
        hides,
        Reply::reader(FinalStatus::OK, None, io::repeat(0)),
        Reply::stream(FinalStatus::OK, None, futures_lite::io::repeat(0)),
    ] {
        let error = reply.write_to(&mut Cap(100_000)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::FileTooLarge);
    }
    assert_eq!(told.load(Ordering::Relaxed), 1);
}

/// The next read, or whatever a writer does after a flush, may wait for
/// somebody to have seen what came before.
#[test]
fn what_a_source_gives_is_flushed_before_it_goes_on() {
    #[derive(Clone, Default)]
    struct Flushed(Arc<AtomicUsize>, usize);
    impl Write for Flushed {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.1 += data.len();
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.store(self.1, Ordering::Relaxed);
            Ok(())
        }
    }
    /// Three bytes, each once those before it are through.
    struct Turns(Flushed, usize);
    impl Turns {
        fn next(&mut self, buf: &mut [u8]) -> usize {
            assert_eq!(self.0.0.load(Ordering::Relaxed), self.1);
            if self.1 == 3 {
                return 0;
            }
            buf[0] = b'x';
            self.1 += 1;
            1
        }
    }
    impl Read for Turns {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Ok(self.next(buf))
        }
    }
    impl futures_lite::AsyncRead for Turns {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut [u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Ok(self.next(buf)))
        }
    }
    for filtered in [false, true] {
        for kind in 0..3 {
            let mut out = Flushed::default();
            let mut turns = Turns(out.clone(), 0);
            let reply = match kind {
                0 => Reply::stream(FinalStatus::OK, None, turns),
                1 => Reply::reader(FinalStatus::OK, None, turns),
                _ => Reply::writer(FinalStatus::OK, None, move |out| {
                    while turns.next(&mut [0]) > 0 {
                        out.write_all(b"x")?;
                        out.flush()?;
                    }
                    Ok(())
                }),
            };
            let reply = if filtered {
                reply.filter_body(Same)
            } else {
                reply
            };
            reply.write_to(&mut out).unwrap();
            assert_eq!(out.1, 3);
        }
    }
}

/// Asked again it might give an end, which its reader would believe.
#[test]
fn no_asynchronous_source_is_asked_again_after_an_error() {
    struct Once(Option<ErrorKind>);
    impl futures_lite::AsyncRead for Once {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut [u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let kind = self.0.take().expect("asked again");
            std::task::Poll::Ready(Err(kind.into()))
        }
    }
    for kind in [ErrorKind::Interrupted, ErrorKind::WouldBlock] {
        for get in [write, pull] {
            for filtered in [false, true] {
                let mut reply = Reply::stream(FinalStatus::OK, None, Once(Some(kind)));
                if filtered {
                    reply = reply.filter_body(Same);
                }
                assert_eq!(get(reply).unwrap_err().kind(), ErrorKind::Other);
            }
        }
    }
}

#[test]
fn a_body_declared_empty_is_checked_and_its_filters_are_finished() {
    struct More;
    impl BodyFilter for More {
        fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> io::Result<()> {
            panic!("there is nothing")
        }
        fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
            out.extend_from_slice(b"end");
            Ok(())
        }
    }
    for get in [write, pull] {
        let empty = || Reply::reader(FinalStatus::OK, Some(0), io::empty());
        assert_eq!(get(empty()).unwrap(), b"");
        assert_eq!(get(empty().filter_body(More)).unwrap(), b"end");
        let extra = Reply::reader(FinalStatus::OK, Some(0), &b"x"[..]);
        let error = get(extra).unwrap_err();
        let cause = error.get_ref().and_then(|e| e.downcast_ref());
        assert_eq!(
            cause,
            Some(&UsageError::BodyOverrun {
                remaining: 0,
                attempted: 1
            })
        );
    }
}

/// And an event can be had before the next one exists.
#[test]
fn a_blocking_reader_gives_what_there_is() {
    let (go, turn) = mpsc::channel::<()>();
    let reply = Reply::writer(FinalStatus::OK, None, move |out| {
        for n in 0..3 {
            write!(out, "{n}")?;
            out.flush()?;
            turn.recv().map_err(io::Error::other)?;
        }
        Ok(())
    });
    let mut reader = reply.into_blocking_reader().unwrap();
    let mut byte = [0; 8];
    for n in *b"012" {
        assert_eq!(reader.read(&mut byte).unwrap(), 1);
        assert_eq!(byte[0], n);
        go.send(()).unwrap();
    }
    assert_eq!(reader.read(&mut byte).unwrap(), 0);
}

#[test]
fn an_upgrade_has_no_body_and_is_not_taken_over() {
    for get in [write, pull] {
        let head = Response::switching_protocols("test");
        let reply = Reply::takeover(head, |_| panic!("there is no connection"));
        assert_eq!(reply.response().status(), 101);
        assert_eq!(get(reply).unwrap(), b"");
    }
}

#[test]
fn a_panic_of_a_body_comes_out_where_it_is_written() {
    let reply = Reply::writer(FinalStatus::OK, None, |_| {
        std::panic::panic_any("test producer panic")
    });
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| write(reply)));
    let payload = caught.unwrap_err();
    assert_eq!(payload.downcast_ref(), Some(&"test producer panic"));
}
