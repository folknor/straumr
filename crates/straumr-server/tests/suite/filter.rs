//! Filters around reply bodies, apart from what they look like on the wire,
//! which `conformance.rs` compares between the drivers.
#![cfg(feature = "web")]
use crate::support;
use futures_lite::{AsyncReadExt as _, future::block_on, io::Cursor};
use std::{
    io::{self, ErrorKind, Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
use straumr_http_core::OutgoingBody;
use straumr_server::{
    BodyError, BodyLimit, FinalStatus, Method, Response, UsageError,
    web::{self, App, BodyFilter, Config, ContextInfo, NoWorker, Reply, Request, blocking::Server},
};
use straumr_test_host::{AskedClock, Peer};
use straumr_test_wait::{eventually, patience};

mod sent_on;

fn unanswered() -> Response {
    panic!("the layer answers")
}
fn ok() -> Response {
    Response::new(FinalStatus::OK)
}
fn request() -> Request {
    let request = Request::build(Method::GET, "/").header("host", "a");
    request.body("").unwrap()
}

type Length = fn(Option<u64>) -> Option<u64>;
/// Does what the test says, and counts how often it is asked.
struct Filter<P, F> {
    push: P,
    finish: F,
    length: Length,
    calls: Arc<AtomicUsize>,
}
impl<P, F> BodyFilter for Filter<P, F>
where
    P: FnMut(&[u8], &mut Vec<u8>) -> io::Result<()> + Send + 'static,
    F: FnMut(&mut Vec<u8>) -> io::Result<()> + Send + 'static,
{
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        assert!(!data.is_empty());
        self.calls.fetch_add(1, Ordering::SeqCst);
        (self.push)(data, out)
    }
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        (self.finish)(out)
    }
    fn length(&self, source: Option<u64>) -> Option<u64> {
        (self.length)(source)
    }
}
fn filter<P, F>(push: P, finish: F, length: Length) -> (Filter<P, F>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let filter = Filter {
        push,
        finish,
        length,
        calls: Arc::clone(&calls),
    };
    (filter, calls)
}
#[expect(clippy::unnecessary_wraps, reason = "It is a filter's push")]
fn same(data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    out.extend_from_slice(data);
    Ok(())
}
#[expect(clippy::unnecessary_wraps, reason = "It is a filter's push")]
fn nothing(_: &[u8], _: &mut Vec<u8>) -> io::Result<()> {
    Ok(())
}
#[expect(clippy::unnecessary_wraps, reason = "It is a filter's finish")]
fn done(_: &mut Vec<u8>) -> io::Result<()> {
    Ok(())
}
fn known(source: Option<u64>) -> Option<u64> {
    source
}
fn unknown(_: Option<u64>) -> Option<u64> {
    None
}

/// The same bytes from every kind of source.
fn sources(len: Option<u64>, bytes: &'static [u8]) -> [Reply; 3] {
    [
        Reply::stream(FinalStatus::OK, len, Cursor::new(bytes)),
        Reply::reader(FinalStatus::OK, len, bytes),
        Reply::writer(FinalStatus::OK, len, move |out| {
            for byte in bytes {
                out.write_all(&[*byte])?;
            }
            out.flush()
        }),
    ]
}
fn read(reply: Reply) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut reader = reply.into_reader()?;
    let result = block_on(reader.read_to_end(&mut bytes));
    if result.is_err() {
        // A failure never turns into an end.
        assert!(block_on(reader.read(&mut [0])).is_err());
    }
    result.map(|_| bytes)
}
fn write(reply: Reply) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reply.write_to(&mut bytes).map(|()| bytes)
}
type ReadAll = fn(Reply) -> io::Result<Vec<u8>>;
/// On a worker if the source is synchronous, and on this thread.
const READS: [ReadAll; 2] = [read, write];
fn mismatched(error: &io::Error) -> bool {
    let cause = error.get_ref().and_then(|e| e.downcast_ref::<UsageError>());
    matches!(
        cause,
        Some(UsageError::BodyOverrun { .. } | UsageError::BodyIncomplete { .. })
    )
}

#[test]
fn what_a_filter_holds_goes_through_the_ones_after_it() {
    let held = |mark: u8| {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let taken = Arc::clone(&bytes);
        filter(
            move |data: &[u8], _: &mut Vec<u8>| {
                bytes.lock().unwrap().extend_from_slice(data);
                Ok(())
            },
            move |out: &mut Vec<u8>| {
                out.append(&mut taken.lock().unwrap());
                out.push(mark);
                Ok(())
            },
            |source| source.map(|n| n + 1),
        )
        .0
    };
    let buffered = || Reply::from(ok().body(&b"abc"[..]));
    for read in READS {
        let all = sources(Some(3), b"abc").into_iter().chain([buffered()]);
        for reply in all {
            let reply = reply.filter_body(held(b'1')).filter_body(held(b'2'));
            assert_eq!(reply.outgoing_body(), OutgoingBody::Length(5));
            assert_eq!(read(reply).unwrap(), b"abc12");
        }
    }
}

/// Holds everything until it is told not to, and says which call it was that gave it.
struct Holds {
    mark: u8,
    held: Vec<u8>,
    flush: fn(&mut Vec<u8>) -> io::Result<()>,
}
fn holds(mark: u8) -> Holds {
    Holds {
        mark,
        held: Vec::new(),
        flush: |_| Ok(()),
    }
}
impl BodyFilter for Holds {
    fn push(&mut self, data: &[u8], _: &mut Vec<u8>) -> io::Result<()> {
        self.held.extend_from_slice(data);
        Ok(())
    }
    fn flush(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        assert!(!self.held.is_empty(), "flushed for nothing");
        out.append(&mut self.held);
        out.push(self.mark);
        (self.flush)(out)
    }
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        out.append(&mut self.held);
        out.push(b'.');
        Ok(())
    }
}

#[test]
fn a_flush_goes_through_all_filters_and_only_for_something_new() {
    let writer = || {
        Reply::writer(FinalStatus::OK, None, |out| {
            out.flush()?;
            out.write_all(b"ab")?;
            out.flush()?;
            out.flush()?;
            out.write_all(b"c")
        })
    };
    for read in READS {
        let reply = writer().filter_body(holds(b'1')).filter_body(holds(b'2'));
        assert_eq!(read(reply).unwrap(), b"ab12c..");
        // The second has nothing to say of what the first keeps.
        let silent = filter(nothing, done, unknown).0;
        let reply = writer().filter_body(silent).filter_body(holds(b'2'));
        assert_eq!(read(reply).unwrap(), b".");
        // A synchronous reader cannot say when somebody waits.
        let reply = Reply::reader(FinalStatus::OK, None, &b"ab"[..]).filter_body(holds(b'1'));
        assert_eq!(read(reply).unwrap(), b"ab1.");
        // This one never waits.
        let reply =
            Reply::stream(FinalStatus::OK, None, Cursor::new(b"ab")).filter_body(holds(b'1'));
        assert_eq!(read(reply).unwrap(), b"ab.");
    }
}

/// None of what a failed flush has put together goes out, and the source cannot hide it.
#[test]
fn a_flush_that_fails_is_the_end_of_the_body() {
    fn fails(_: &mut Vec<u8>) -> io::Result<()> {
        Err(ErrorKind::WouldBlock.into())
    }
    fn panics(_: &mut Vec<u8>) -> io::Result<()> {
        panic!("test flush panic")
    }
    for flush in [fails, panics] {
        for read in READS {
            let reply = Reply::writer(FinalStatus::OK, None, |out| {
                out.write_all(b"ab")?;
                let flushed =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| out.flush()));
                assert!(!matches!(flushed, Ok(Ok(()))));
                assert!(out.flush().is_err());
                Ok(())
            });
            let bad = Holds {
                flush,
                ..holds(b'2')
            };
            let reply = reply.filter_body(holds(b'1')).filter_body(bad);
            let error = read(reply).unwrap_err();
            assert_ne!(error.kind(), ErrorKind::WouldBlock);
        }
        // An asynchronous source has nothing after the first piece.
        let mut given = false;
        let pieces = futures_lite::stream::poll_fn(move |_| {
            if std::mem::replace(&mut given, true) {
                return std::task::Poll::Pending;
            }
            std::task::Poll::Ready(Some(Ok("ab")))
        });
        let bad = Holds {
            flush,
            ..holds(b'1')
        };
        let reply = Reply::chunks(FinalStatus::OK, None, pieces).filter_body(bad);
        let mut reader = reply.into_reader().unwrap();
        let mut out = [0; 16];
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            block_on(reader.read(&mut out))
        }));
        assert!(!matches!(read, Ok(Ok(_))));
        assert!(block_on(reader.read(&mut out)).is_err());
    }
}

/// Also of a reply without filters, which could otherwise be passed on as a
/// whole one.
#[test]
fn a_reader_is_held_to_every_length() {
    READS.into_iter().for_each(held_to_every_length);
}
fn held_to_every_length(read: ReadAll) {
    for len in [2, 4] {
        for reply in sources(Some(len), b"abc") {
            assert!(mismatched(&read(reply).unwrap_err()));
        }
        for reply in sources(Some(len), b"abc") {
            let reply = reply.filter_body(filter(same, done, unknown).0);
            assert!(mismatched(&read(reply).unwrap_err()));
        }
    }
    // The first promises more than it gives, and the second hides that.
    for reply in sources(Some(3), b"abc") {
        let short = filter(same, done, |source| source.map(|n| n + 1)).0;
        let mut first = true;
        let (cover, _) = filter(
            move |_: &[u8], out: &mut Vec<u8>| {
                if std::mem::take(&mut first) {
                    out.extend_from_slice(b"four");
                }
                Ok(())
            },
            |_: &mut Vec<u8>| panic!("the one before it has failed"),
            known,
        );
        let reply = reply.filter_body(short).filter_body(cover);
        assert!(mismatched(&read(reply).unwrap_err()));
    }
}

/// Neither `Interrupted` nor `WouldBlock` has the same bytes come again, and
/// the cause stays.
#[test]
fn a_filter_fails_once() {
    for kind in [
        ErrorKind::Interrupted,
        ErrorKind::WouldBlock,
        ErrorKind::InvalidData,
    ] {
        let all = READS.map(|read| sources(None, b"abc").map(|reply| (read, reply)));
        for (read, reply) in all.into_iter().flatten() {
            let push = move |_: &[u8], _: &mut Vec<u8>| Err(io::Error::new(kind, "test failure"));
            let (failing, calls) = filter(push, done, unknown);
            let error = read(reply.filter_body(failing)).unwrap_err();
            assert_eq!(error.to_string(), "test failure");
            let expected = match kind {
                ErrorKind::InvalidData => kind,
                _ => ErrorKind::Other,
            };
            assert_eq!(error.kind(), expected);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn a_source_that_hides_a_failure_has_failed() {
    READS.into_iter().for_each(hidden_failure);
}
fn hidden_failure(read: ReadAll) {
    let reply = Reply::writer(FinalStatus::OK, None, |out| {
        assert!(out.write_all(b"abc").and_then(|()| out.flush()).is_err());
        assert!(out.write_all(b"abc").is_err());
        assert!(out.flush().is_err());
        Ok(())
    });
    let (failing, calls) = filter(
        |_: &[u8], _: &mut Vec<u8>| Err(ErrorKind::InvalidData.into()),
        done,
        unknown,
    );
    let error = read(reply.filter_body(failing)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let reply = Reply::writer(FinalStatus::OK, None, |out| {
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            out.write_all(b"abc")?;
            out.flush()
        }));
        assert!(caught.is_err());
        Ok(())
    });
    let (failing, calls) = filter(
        |_: &[u8], _: &mut Vec<u8>| panic!("test filter panic"),
        done,
        unknown,
    );
    assert!(read(reply.filter_body(failing)).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// Whoever catches the panic gets nothing of what that call had done, least of
/// all what only the first filter has seen.
#[test]
fn a_panic_leaves_no_output_behind() {
    let (first, _) = filter(same, done, unknown);
    let push = |_: &[u8], out: &mut Vec<u8>| {
        out.extend_from_slice(b"partial");
        panic!("test filter panic")
    };
    let (second, calls) = filter(push, done, unknown);
    let reply = Reply::stream(FinalStatus::OK, None, Cursor::new(b"abc"));
    let mut reader = reply
        .filter_body(first)
        .filter_body(second)
        .into_reader()
        .unwrap();
    let mut out = [0; 16];
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        block_on(reader.read(&mut out))
    }));
    assert!(caught.is_err());
    for _ in 0..2 {
        assert!(block_on(reader.read(&mut out)).is_err());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A failed reader that is kept lets go of the worker behind it, also if it
/// failed by a panic and nobody asks it again.
#[test]
fn a_panic_lets_go_of_the_source() {
    struct Panics {
        _held: Arc<()>,
        good: bool,
    }
    impl futures_lite::AsyncRead for Panics {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            out: &mut [u8],
        ) -> std::task::Poll<io::Result<usize>> {
            assert!(self.good, "test source panic");
            self.good = false;
            out[0] = b'x';
            std::task::Poll::Ready(Ok(1))
        }
    }
    for (len, good, panics) in [
        (None, true, true),
        (None, false, false),
        (Some(1), false, false),
    ] {
        let held = Arc::new(());
        let source = Panics {
            _held: Arc::clone(&held),
            good,
        };
        let mut reply = Reply::stream(FinalStatus::OK, len, source);
        if len.is_none() {
            let push = move |data: &[u8], out: &mut Vec<u8>| {
                assert!(!panics, "test filter panic");
                same(data, out)
            };
            reply = reply.filter_body(filter(push, done, unknown).0);
        }
        let mut reader = reply.into_reader().unwrap();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            block_on(reader.read(&mut [0]))
        }));
        assert!(caught.is_err());
        assert_eq!(Arc::strong_count(&held), 1);
        assert!(block_on(reader.read(&mut [0])).is_err());
    }
}

/// A producer that catches a panic of the driver below its filters has lost
/// output, though every filter has done its part.
#[test]
fn a_panic_below_the_filters_fails_the_body() {
    // The server's other threads read the clock too.
    thread_local! {
        static ARMED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    const MORE: usize = straumr_server::BLOCK + 1;
    for filtered in [false, true] {
        let (tx, seen) = mpsc::channel();
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let tx = tx.clone();
                let reply = Reply::writer(FinalStatus::OK, None, move |out| {
                    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        if filtered {
                            out.write_all(b"x")?;
                        } else {
                            ARMED.set(true);
                            out.write_all(&[b'x'; MORE])?;
                        }
                        out.flush()
                    }));
                    tx.send((caught.is_err(), out.flush().is_err())).unwrap();
                    Ok(())
                });
                // More than the driver takes without a write, which asks for the
                // time.
                let push = |_: &[u8], out: &mut Vec<u8>| {
                    ARMED.set(true);
                    out.extend_from_slice(&[b'x'; MORE]);
                    Ok(())
                };
                async move {
                    if filtered {
                        reply.filter_body(filter(push, done, unknown).0)
                    } else {
                        reply
                    }
                }
            }),
        );
        let mut config = Config::default();
        config.transport.clocks.monotonic =
            Some(straumr_base::Shared::new(AskedClock::new(|| {
                assert!(!ARMED.replace(false), "test clock panic");
            })));
        let (mut peer, finish) = serve(app, true, config);
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut out = Vec::new();
        peer.read_to_end(&mut out).unwrap();
        assert_eq!(seen.recv_timeout(patience()), Ok((true, true)));
        assert!(out.starts_with(b"HTTP/1.1 200 "));
        assert!(!out.ends_with(b"0\r\n\r\n"));
        finish();
    }
}

/// Too much from a source is noticed before any of what waits goes out.
#[test]
fn a_filter_sees_nothing_past_the_declared_length() {
    use straumr_server::BLOCK;
    let reply = || {
        Reply::writer(FinalStatus::OK, Some(BLOCK as u64), |out| {
            out.write_all(&[b'x'; BLOCK])?;
            assert_eq!(out.write(&[])?, 0);
            assert!(out.write_all(b"y").is_err());
            Ok(())
        })
    };
    for read in READS {
        let (untouched, calls) = filter(same, done, unknown);
        let error = read(reply().filter_body(untouched)).unwrap_err();
        assert!(mismatched(&error));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    let mut out = Vec::new();
    assert!(mismatched(&reply().write_to(&mut out).unwrap_err()));
    assert!(out.is_empty());
}

/// Nor does a client get a full block that was to go out with it.
#[test]
fn a_writer_in_place_sends_nothing_once_it_says_too_much() {
    use straumr_server::BLOCK;
    let (tx, told) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let tx = tx.clone();
            let reply = Reply::writer(FinalStatus::OK, Some(BLOCK as u64 + 1), move |out| {
                out.write_all(&[b'x'; BLOCK])?;
                // It stays with that, whatever the writer makes of it.
                let failed = [
                    out.write(b"yz").err(),
                    out.write(b"y").err(),
                    out.flush().err(),
                ];
                tx.send(failed).unwrap();
                Ok(())
            });
            async { reply }
        }),
    );
    let (mut peer, finish) = serve(app, true, Config::default());
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = Vec::new();
    peer.read_to_end(&mut out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200 ") && out.ends_with(b"\r\n\r\n"));
    for error in told.recv_timeout(patience()).unwrap() {
        assert!(mismatched(&error.unwrap()));
    }
    finish();
}

/// A worker that goes on after that hears why nobody takes the rest.
#[test]
fn a_writer_on_a_worker_hears_that_it_has_said_too_much() {
    let (tx, told) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let tx = tx.clone();
            let reply = Reply::writer(FinalStatus::OK, Some(1), move |out| {
                out.write_all(b"ab")?;
                // The driver finds out, and not the worker.
                out.flush()?;
                let mut failed = None;
                eventually("the driver to find out", || {
                    failed = out.flush().err();
                    failed.is_some()
                });
                let error = failed.unwrap();
                tx.send(mismatched(&error)).unwrap();
                Err(error)
            });
            async { reply }
        }),
    );
    let (mut peer, finish) = serve(app, false, Config::default());
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .unwrap();
    assert!(told.recv_timeout(patience()).unwrap());
    let mut out = Vec::new();
    peer.read_to_end(&mut out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200 ") && out.ends_with(b"\r\n\r\n"));
    finish();
}

/// The worker of a body nobody reads any more is free again, though what its
/// source gives never gets as far as the reader.
#[test]
fn a_silent_filter_does_not_keep_a_worker() {
    // Hold the worker for the busy check once the silent filter has
    // consumed a byte. For the unfiltered source hold the first read,
    // since its second byte would immediately end the worker.
    struct Endless {
        first: bool,
        gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    }
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.first {
                self.first = false;
            } else if let Some((started, resume)) = self.gate.take() {
                started.send(()).map_err(io::Error::other)?;
                resume.recv_timeout(patience()).map_err(io::Error::other)?;
            }
            buf[0] = b'x';
            Ok(1)
        }
    }
    // The last one is too long, which its reader finds out. It is kept, and
    // the worker is free all the same.
    for kind in 0..3 {
        let (tx, started) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let first = Mutex::new(Some((tx, released)));
        let mut app = App::default();
        app.max_workers(1);
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let (silent, _) = filter(nothing, done, unknown);
                let mut endless = Endless {
                    first: kind != 2,
                    gate: first.lock().unwrap().take(),
                };
                let reply = match kind {
                    0 => Reply::writer(FinalStatus::OK, None, move |out| {
                        loop {
                            let _one = endless.read(&mut [0])?;
                            out.write_all(b"x")?;
                            out.flush()?;
                        }
                    })
                    .filter_body(silent),
                    1 => Reply::reader(FinalStatus::OK, None, endless).filter_body(silent),
                    _ => Reply::reader(FinalStatus::OK, Some(1), endless),
                };
                async { reply }
            }),
        );
        let call = || block_on(app.call(request())).into_reader();
        let mut reader = call().unwrap();
        started.recv_timeout(patience()).unwrap();
        let busy = call().err().unwrap();
        assert!(busy.get_ref().unwrap().is::<NoWorker>());
        resume.send(()).unwrap();
        if kind == 2 {
            assert!(mismatched(
                &block_on(reader.read_to_end(&mut Vec::new())).unwrap_err()
            ));
        }
        let failed = (kind == 2).then_some(reader);
        eventually("the worker to be free", || call().is_ok());
        drop(failed);
    }
}

/// Nor does one that was declared empty, once its connection is over.
#[test]
fn a_silent_empty_body_does_not_keep_a_worker() {
    let (tx, ended) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let tx = tx.clone();
            let reply = Reply::writer(FinalStatus::OK, Some(0), move |out| {
                eventually("the end of the connection", || out.flush().is_err());
                tx.send(()).unwrap();
                Ok(())
            });
            async { reply.filter_body(filter(same, done, unknown).0) }
        }),
    );
    let config = Config {
        silence: straumr_base::time::Timeout::After(Duration::from_millis(50)),
        ..Config::default()
    };
    let (mut peer, finish) = serve(app, false, config);
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .unwrap();
    // It has ended, or was dropped before a slow thread got to start it.
    assert_ne!(
        ended.recv_timeout(patience()),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    let mut out = Vec::new();
    peer.read_to_end(&mut out).unwrap();
    assert!(!out.starts_with(b"HTTP/1.1 200 "));
    finish();
}

/// The head of a body that a filter takes away is there before its source has
/// ended, and the body does not end before that.
#[test]
fn a_head_does_not_wait_for_what_a_filter_takes_away() {
    for (server, fails) in [(false, false), (false, true), (true, false), (true, true)] {
        let (seen, turn) = mpsc::channel::<()>();
        let turn = Mutex::new(Some(turn));
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let turn = turn.lock().unwrap().take().unwrap();
                let reply = Reply::writer(FinalStatus::OK, None, move |out| {
                    out.write_all(b"abc")?;
                    out.flush()?;
                    turn.recv_timeout(patience())
                        .map_err(|_| io::Error::other("nobody saw the head"))?;
                    if fails {
                        return Err(io::Error::other("test failure"));
                    }
                    Ok(())
                });
                async { reply.filter_body(filter(nothing, done, |_| Some(0)).0) }
            }),
        );
        let (mut peer, finish) = serve(app, server, Config::default());
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut out = Vec::new();
        straumr_test_host::read_head(&mut peer);
        seen.send(()).unwrap();
        peer.read_to_end(&mut out).unwrap();
        assert_eq!(out, if fails { &b""[..] } else { b"0\r\n\r\n" });
        finish();
    }
}

/// A connection to the server, or to a driver that needs a worker.
fn serve(app: App, server: bool, config: Config) -> (Peer, Box<dyn FnOnce()>) {
    if server {
        let mut server = Server::new(app);
        server.config = config;
        let running = support::Running::start(server);
        let peer = running.connect();
        return (peer, Box::new(move || running.finish()));
    }
    let (peer, stream) = support::connection();
    let task = thread::spawn(move || {
        let socket = straumr_server::blocking::Socket::new(stream).unwrap();
        // What ends a connection is for the peer to see here.
        drop(web::serve_connection(
            socket,
            &app,
            config,
            ContextInfo::default(),
            Default::default(),
        ));
    });
    let finish = move || {
        straumr_test_wait::joined("task", patience(), task);
    };
    (peer, Box::new(finish))
}

/// The next read may wait for somebody who has to see these bytes first.
#[test]
fn what_a_reader_gives_goes_out_before_it_is_asked_again() {
    struct Turns(mpsc::Receiver<()>, usize);
    impl Read for Turns {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.1 > 0 {
                self.0
                    .recv_timeout(patience())
                    .map_err(|_| io::Error::other("nobody saw it"))?;
            }
            self.1 += 1;
            if self.1 == 4 {
                return Ok(0);
            }
            buf[..5].copy_from_slice(b"ready");
            Ok(5)
        }
    }
    for server in [false, true] {
        for filtered in [false, true] {
            let (seen, turn) = mpsc::channel();
            let turn = Mutex::new(Some(turn));
            let mut app = App::default();
            app.routes.add(
                Method::GET,
                "/",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| {
                    let turns = Turns(turn.lock().unwrap().take().unwrap(), 0);
                    let mut reply = Reply::reader(FinalStatus::OK, None, turns);
                    if filtered {
                        reply = reply.filter_body(filter(same, done, unknown).0);
                    }
                    async { reply }
                }),
            );
            let (mut peer, finish) = serve(app, server, Config::default());
            peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut out = Vec::new();
            for turn in 1..=3 {
                while String::from_utf8_lossy(&out).matches("ready").count() < turn {
                    let mut byte = [0];
                    peer.read_exact(&mut byte).unwrap();
                    out.push(byte[0]);
                }
                seen.send(()).unwrap();
            }
            peer.read_to_end(&mut out).unwrap();
            assert!(out.ends_with(b"\r\n0\r\n\r\n"));
            finish();
        }
    }
}

/// The last byte is held back until the source has ended well, and the one
/// before it must not be.
#[test]
fn a_source_that_waits_after_its_last_byte_is_not_waited_for() {
    /// How often it was asked, how many bytes it has, and whether it fails
    /// once the first was seen.
    struct Turns(mpsc::Receiver<()>, usize, usize, bool);
    impl Read for Turns {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1 += 1;
            if self.1 == 3 {
                self.0
                    .recv_timeout(patience())
                    .map_err(|_| io::Error::other("nobody saw it"))?;
                if self.3 {
                    return Err(io::Error::other("test failure"));
                }
            }
            if self.1 > self.2 {
                return Ok(0);
            }
            buf[0] = b"ABC"[self.1 - 1];
            Ok(1)
        }
    }
    /// Two bytes, whatever comes.
    struct Two(usize);
    impl BodyFilter for Two {
        fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
            let n = data.len().min(self.0);
            self.0 -= n;
            out.extend_from_slice(&data[..n]);
            Ok(())
        }
        fn length(&self, _: Option<u64>) -> Option<u64> {
            Some(2)
        }
    }
    for (filtered, fails) in [(false, false), (false, true), (true, false), (true, true)] {
        // Whether the two come together is a matter of luck.
        for _ in 0..20 {
            let (seen, turn) = mpsc::channel();
            let turn = Mutex::new(Some(turn));
            let mut app = App::default();
            app.routes.add(
                Method::GET,
                "/",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| {
                    let turn = turn.lock().unwrap().take().unwrap();
                    let reply = if filtered {
                        Reply::reader(FinalStatus::OK, None, Turns(turn, 0, 3, fails))
                            .filter_body(Two(2))
                    } else {
                        Reply::reader(FinalStatus::OK, Some(2), Turns(turn, 0, 2, fails))
                    };
                    async { reply }
                }),
            );
            let (mut peer, finish) = serve(app, false, Config::default());
            peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut out = Vec::new();
            while !out.ends_with(b"\r\n\r\nA") {
                let mut byte = [0];
                peer.read_exact(&mut byte).unwrap();
                out.push(byte[0]);
            }
            seen.send(()).unwrap();
            out.clear();
            let ended = peer.read_to_end(&mut out);
            // Cut off, and not merely silent.
            assert!(match ended {
                Ok(_) => true,
                Err(error) => fails && error.kind() == io::ErrorKind::ConnectionReset,
            });
            assert_eq!(out, if fails { &b""[..] } else { b"B" });
            finish();
        }
    }
}

/// It keeps its status and what the filters make of it, unless they fail.
#[test]
fn a_filtered_answer_to_a_failed_upload_is_complete() {
    let post = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n".as_slice();
    for fails in [false, true] {
        let mut app = App::default();
        let (tx, rx) = mpsc::channel();
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(9),
            straumr_server::web::Handler::future(move |req| async move {
                assert!(req.body().collect(BodyLimit(9)).await.is_err());
                let answer = Response::new(FinalStatus::new(422).unwrap()).body(&b"why"[..]);
                let finish = move |out: &mut Vec<u8>| {
                    if fails {
                        return Err(io::Error::other("test failure"));
                    }
                    out.extend_from_slice(b" not");
                    Ok(())
                };
                Reply::from(answer).filter_body(filter(same, finish, unknown).0)
            }),
        );
        let mut outer = App::default();
        let inner = Arc::new(app);
        // Without a route the upload would be refused at its head.
        outer.routes.add(
            Method::POST,
            "/",
            BodyLimit(9),
            straumr_server::web::Handler::future(|_| async { unanswered() }),
        );
        outer.routes.layer(move |req, _| {
            let (inner, tx) = (Arc::clone(&inner), tx.clone());
            async move {
                let reply = inner.call(req).await;
                let outcome = reply.outcome();
                assert!(matches!(
                    outcome.decision,
                    straumr_server::web::ReplyDecision::Answered
                ));
                let error = outcome.spoiled.map(ToString::to_string);
                assert_eq!(error, outcome.failure().map(ToString::to_string));
                tx.send((outcome.upload.cloned(), error)).unwrap();
                reply
            }
        });
        // A held body is not a silent one, whatever the budget for that.
        let config = Config {
            silence: straumr_base::time::Timeout::After(Duration::ZERO),
            ..Config::default()
        };
        let out = block_on(outer.exchange(post, config)).unwrap();
        let out = String::from_utf8(out).unwrap();
        let (failure, error) = rx.recv().unwrap();
        assert!(
            matches!(failure, Some(BodyError::Receive(straumr_server::ReceiveError::Peer(peer))) if !matches!(peer, straumr_server::HttpRule::OverLimit(_)))
        );
        assert!(out.contains("connection: close\r\n"), "{out}");
        if fails {
            assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
            assert!(out.ends_with("\r\n\r\n"), "{out}");
            assert_eq!(error.as_deref(), Some("test failure"));
        } else {
            assert!(out.starts_with("HTTP/1.1 422 "), "{out}");
            assert!(out.contains("content-length: 7\r\n"), "{out}");
            assert!(out.ends_with("\r\n\r\nwhy not"), "{out}");
            assert_eq!(error, None);
        }
    }
}

/// The filters of such an answer run early, and what comes of them has a length.
#[test]
fn a_filtered_answer_to_a_failed_upload_tells_head_no_length_of_its_own() {
    let failed = "HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n";
    for (method, declared, length) in [
        ("HEAD", false, None),
        ("HEAD", true, Some("content-length: 2")),
        ("POST", false, Some("content-length: 2")),
    ] {
        let mut app = App::default();
        // One around the handler, and one around the settled reply of the app.
        let layer = || {
            let finish = |out: &mut Vec<u8>| {
                out.push(b'!');
                Ok(())
            };
            filter(same, finish, |n| n.map(|n| n + 1)).0
        };
        for route in [Method::HEAD, Method::POST] {
            app.routes.add(
                route,
                "/",
                BodyLimit(9),
                straumr_server::web::Handler::future(move |req| async move {
                    assert!(req.body().collect(BodyLimit(9)).await.is_err());
                    let answer = Response::new(FinalStatus::new(422).unwrap());
                    let answer = if declared {
                        answer.body(&b""[..])
                    } else {
                        answer
                    };
                    Reply::from(answer).filter_body(layer())
                }),
            );
        }
        app.routes
            .layer(move |req, next| async move { next.run(req).await.filter_body(layer()) });
        let wire = format!("{method} / {failed}");
        let out = block_on(app.exchange(wire.as_bytes(), Config::default())).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("HTTP/1.1 422 "), "{out}");
        let said = out.lines().find(|line| line.starts_with("content-length"));
        assert_eq!(said, length, "{method} {declared}: {out}");
        let body = if method == "HEAD" { "" } else { "!!" };
        assert!(out.ends_with(&format!("\r\n\r\n{body}")), "{out}");
    }
}

#[test]
fn a_filtered_buffered_reply_needs_no_patience() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Reply::from(ok().body(&b"abc"[..])).filter_body(filter(same, done, known).0)
        }),
    );
    let config = Config {
        silence: straumr_base::time::Timeout::After(Duration::ZERO),
        ..Config::default()
    };
    // In memory nobody has such a budget.
    let (mut peer, finish) = serve(app, true, config);
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = Vec::new();
    peer.read_to_end(&mut out).unwrap();
    assert!(out.ends_with(b"\r\n\r\nabc"));
    finish();
}

/// The layer holds the only worker while it adds the filter, and nothing runs
/// that is thrown away.
#[test]
fn a_filter_starts_nothing() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let mut app = App::default();
    app.max_workers(1);
    app.routes.layer(|req, next| async move {
        let discard = req.head().method_str() == "DELETE";
        let reply = next.run(req).await;
        if discard {
            return Response::new(FinalStatus::NO_CONTENT).into();
        }
        reply
    });
    app.routes.sync_layer(move |req, next| {
        let reply = next.run(req).header("etag", "\"1\"").without_header("ETag");
        reply.filter_body(Filter {
            push: same,
            finish: done,
            length: known,
            calls: Arc::clone(&counted),
        })
    });
    for method in [Method::DELETE, Method::GET] {
        app.routes.add(
            method,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::blocking(|req| {
                let discard = req.head().method_str() == "DELETE";
                Reply::writer(FinalStatus::OK, Some(3), move |out| {
                    assert!(!discard, "nobody gets this");
                    out.write_all(b"abc")
                })
            }),
        );
    }
    let wire = b"DELETE / HTTP/1.1\r\nHost: a\r\n\r\nHEAD / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let out = block_on(app.exchange(wire, Config::default())).unwrap();
    let out = String::from_utf8(out).unwrap();
    // For the last request alone.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(out.starts_with("HTTP/1.1 204 "), "{out}");
    assert_eq!(out.matches("content-length: 3\r\n").count(), 2, "{out}");
    assert!(
        out.ends_with("\r\n\r\nabc") && !out.contains("etag"),
        "{out}"
    );
}

#[test]
fn web_contract_reply_reader_keeps_the_first_terminal_outcome() {
    struct Once {
        held: Arc<()>,
        result: Option<io::Result<usize>>,
    }
    impl futures_lite::AsyncRead for Once {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut [u8],
        ) -> std::task::Poll<io::Result<usize>> {
            assert_eq!(Arc::strong_count(&self.held), 2);
            std::task::Poll::Ready(self.result.take().expect("polled after end"))
        }
    }
    for length in [None, Some(0)] {
        for failed in [false, true] {
            let held = Arc::new(());
            let source = Once {
                held: Arc::clone(&held),
                result: Some(if failed {
                    Err(io::Error::new(ErrorKind::InvalidData, "first failure"))
                } else {
                    Ok(0)
                }),
            };
            let mut reader = Reply::stream(FinalStatus::OK, length, source)
                .into_reader()
                .unwrap();
            let first = block_on(reader.read(&mut [0]));
            if failed {
                assert_eq!(first.unwrap_err().to_string(), "first failure");
            } else {
                assert_eq!(first.unwrap(), 0);
            }
            assert_eq!(Arc::strong_count(&held), 1);
            assert_eq!(block_on(reader.read(&mut [0])).is_err(), failed);
        }
    }
}

#[test]
fn filtered_upload_error_is_bounded_before_commit() {
    let input = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n";
    for extra in [0, 1] {
        let mut app = App::default();
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(9),
            straumr_server::web::Handler::future(move |req| async move {
                assert!(req.body().collect(BodyLimit(9)).await.is_err());
                let answer =
                    Response::new(FinalStatus::new(422).unwrap()).body(vec![1; 1024 * 1024]);
                let tail = move |out: &mut Vec<u8>| {
                    out.resize(out.len() + extra, 2);
                    Ok(())
                };
                Reply::from(answer).filter_body(filter(same, tail, unknown).0)
            }),
        );
        let output = block_on(app.exchange(input, Config::default())).unwrap();
        if extra == 0 {
            assert!(output.starts_with(b"HTTP/1.1 422 "));
            assert!(output.ends_with(&vec![1; 1024 * 1024]));
        } else {
            assert!(output.starts_with(b"HTTP/1.1 400 "));
            assert!(output.ends_with(b"\r\n\r\n"));
        }
    }
}
