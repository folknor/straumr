//! Whose failure it was, as the handler, a layer, the client and the receiver
//! of the events see it.
#![cfg(all(
    feature = "web",
    feature = "tokio",
    feature = "json",
    feature = "form",
    feature = "multipart"
))]
use crate::bind::Loopback as _;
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
use straumr_http_core::h1::{ServerConn, ServerEvent};
use straumr_server::{
    BodyError, BodyLimit, Cancelled, ConnectionError, EventSink, FailureCause, FinalStatus, Format,
    ListenerEvent, Method, OwnedRequestHead, Phase, Response, UploadLimit,
    blocking::{self, Decision},
    web::{self, App, BodyFilter, Config, ContextInfo, Reply, Request, multipart::Limits, runtime},
};
use straumr_test_host::{AskedClock, Peer};
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually, patience};

use crate::support;

mod body_errors;
mod cutoffs;
mod deadlines;
#[cfg(feature = "tls")]
mod tls_errors;

use support::{BEYOND, End, Running, split, without_the_end};

const SHORT: Duration = Duration::from_millis(150);

fn ok() -> Response {
    Response::new(FinalStatus::OK)
}

/// Serve on threads or on Tokio until `client` is done, with the events.
fn serve<T>(
    tokio: bool,
    app: App,
    config: impl FnOnce(&mut Config),
    client: impl FnOnce(SocketAddr) -> T,
) -> (T, Vec<ListenerEvent>) {
    let (tx, events) = mpsc::sync_channel(64);
    let (listener, addr) = support::loopback();
    let running = if tokio {
        let mut server = runtime::Server::new(app).with_events(tx);
        config(&mut server.config);
        Running::on_runtime(addr, |stopped| async move {
            server.tcp(support::on_tokio(listener), stopped).await
        })
        .any()
    } else {
        let mut server = web::blocking::Server::new(app)
            .tcp(listener)
            .with_events(tx);
        config(&mut server.config);
        crate::serving(addr, server).any()
    };
    let done = client(addr);
    running.finish();
    // It has ended, so the channel is closed.
    (done, without_the_end(events))
}

fn connect(addr: SocketAddr) -> Peer {
    Peer::loopback(addr)
}
/// For a server that reads the request, or lingers over what it leaves of it. One that hangs
/// up on it unread resets the connection, which can come before the client is done sending:
/// see [`hung_up_on`].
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
/// The server ends the connection without a word. The client sends nothing, so that there is
/// nothing unread that would make a reset of it.
fn hung_up_on(addr: SocketAddr) {
    let mut out = Vec::new();
    connect(addr).read_to_end(&mut out).unwrap();
    assert!(out.is_empty(), "{out:?}");
}
fn failures(events: Vec<ListenerEvent>) -> Vec<(Phase, FailureCause, io::Error)> {
    let failure = |event| match event {
        ListenerEvent::Failure {
            phase,
            cause,
            error,
            ..
        } => (phase, cause, error.into_inner()),
        other => panic!("{other:?}"),
    };
    events.into_iter().map(failure).collect()
}

const GET: &str = "GET /ok HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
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
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(9),
        straumr_server::web::Handler::future(move |mut req| async move {
            let mut out = Vec::new();
            // As an adapter would: the error is an ordinary one then.
            let read = futures_lite::AsyncReadExt::read_to_end(req.reader(), &mut out).await;
            match read {
                Ok(_) => ok().into(),
                Err(error) => {
                    let body = BodyError::of(&error).expect("the body's own");
                    // It says so again.
                    let again = req.body().collect(BodyLimit(1)).await.unwrap_err();
                    assert_eq!(again.to_string(), body.to_string());
                    answer(again)
                }
            }
        }),
    );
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
            app.routes.layer(move |req, next| {
                let tx = tx.clone();
                async move {
                    let reply = next.run(req).await;
                    let large = matches!(
                        reply.outcome().upload,
                        Some(BodyError::Receive(straumr_server::ReceiveError::TooLarge))
                    );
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
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(9),
            straumr_server::web::Handler::future(|req| async {
                match req.body().collect(BodyLimit(1)).await {
                    Ok(_) => Ok(ok()),
                    Err(_) => Err(io::Error::other("the handler's")),
                }
            }),
        );
        let (tx, seen) = mpsc::channel();
        // Further out, it sees the upload of the client.
        let looks = tx.clone();
        app.routes.layer(move |req, next| {
            let tx = looks.clone();
            async move {
                let reply = next.run(req).await;
                tx.send(reply.outcome().upload.is_some()).unwrap();
                reply
            }
        });
        app.routes.layer(move |mut req, next| {
            let tx = tx.clone();
            async move {
                let mut out = Vec::new();
                let read = futures_lite::AsyncReadExt::read_to_end(req.reader(), &mut out);
                assert_eq!(read.await.is_err(), outer);
                let data = vec![0; size];
                let reply = next.run(Request::new(head("POST /"), data).unwrap()).await;
                tx.send(reply.outcome().upload.is_some()).unwrap();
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
        app.routes.layer(move |req, next| {
            let tx = tx.clone();
            async move {
                let reply = next.run(req).await;
                tx.send((
                    reply.outcome().failure().map(io::Error::kind),
                    reply.body_bytes().map(<[u8]>::to_vec),
                ))
                .unwrap();
                reply
            }
        });
        app.routes.layer(move |req, next| {
            let tail = if fails {
                Err(ErrorKind::InvalidData.into())
            } else {
                Ok(&b"tail"[..])
            };
            let tail = Tail(tail, Arc::clone(&count));
            async move { next.run(req).await.filter_body(tail) }
        });
        let (tx, events) = mpsc::sync_channel(8);
        let wire = crate::script::Wire(Memory::new(TOO_MUCH));
        let out = Arc::clone(&wire.0.out);
        let info = ContextInfo::default();
        web::serve_connection(
            wire,
            &app,
            Config::default(),
            info,
            EventSink::new(tx).into(),
        )
        .unwrap();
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
    app.routes.layer(move |req, next| {
        let tx = tx.clone();
        async move {
            let reply = next.run(req).await;
            let large = matches!(
                reply.outcome().upload,
                Some(BodyError::Receive(straumr_server::ReceiveError::TooLarge))
            );
            tx.send((
                reply.outcome().timed_out(),
                large,
                reply.response().status().as_u16(),
            ))
            .unwrap();
            reply
        }
    });
    let clock = HandClock::new();
    let mut config = Config::default();
    config.transport.clocks.monotonic = Some(clock.handle());
    app.request_timeout(straumr_base::time::Timeout::After(SHORT));
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(9),
        straumr_server::web::Handler::future(move |req| {
            let clock = Arc::clone(&clock);
            async move {
                assert!(req.body().collect(BodyLimit(9)).await.is_err());
                clock.advance(SHORT);
                std::future::pending::<Response>().await
            }
        }),
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let out = rt.block_on(app.exchange(TOO_MUCH, config)).unwrap();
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
        Reply::writer(FinalStatus::OK, len, move |out| {
            out.write_all(b"abc")?;
            out.flush()?;
            end()
        })
    }
    type Made = fn() -> Reply;
    let cases: [(Made, Phase, ErrorKind); 9] = [
        // As it may have kept one of another request.
        (
            || {
                writer(
                    || Err(BodyError::Receive(straumr_server::ReceiveError::TooLarge).into()),
                    None,
                )
            },
            Phase::Response,
            ErrorKind::InvalidData,
        ),
        // Ahead of the head, and none of this is about the connection.
        (
            || {
                Reply::writer(FinalStatus::OK, Some(0), |_| {
                    let gone = io::Error::from(Cancelled::Forced);
                    Err(BodyError::Receive(straumr_server::ReceiveError::Io(gone.into())).into())
                })
            },
            Phase::Response,
            ErrorKind::ConnectionAborted,
        ),
        (
            || {
                Reply::writer(FinalStatus::OK, Some(0), |out| {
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
                Reply::stream(FinalStatus::OK, Some(4), cut)
            },
            Phase::Response,
            ErrorKind::Other,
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
    for &driver in crate::drivers::WebListener::ALL {
        let tokio = driver == crate::drivers::WebListener::TokioServer;
        let silent: (Made, Phase, ErrorKind) = (
            || Reply::stream(FinalStatus::OK, None, Silent),
            Phase::Response,
            ErrorKind::TimedOut,
        );
        // Only the silent source should lose to this timer. The others
        // return their own errors, including TimedOut.
        let own = cases.map(|case| (case, straumr_base::time::Timeout::Off));
        let timed = (silent, straumr_base::time::Timeout::After(SHORT));
        for (nth, ((reply, phase, kind), silence)) in own.into_iter().chain([timed]).enumerate() {
            let mut app = App::default();
            app.routes.add(
                Method::GET,
                "/ok",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| async move { reply() }),
            );
            let set = |config: &mut Config| config.silence = silence;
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
impl crate::script::Script for Memory {
    fn receive(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        let n = buf.len().min(self.input.len());
        buf[..n].copy_from_slice(&self.input[..n]);
        self.input.drain(..n);
        Ok(n)
    }
    fn send(&mut self, data: &[u8], _: straumr_base::time::Remaining) -> io::Result<usize> {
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
            app.routes.add(
                Method::GET,
                "/",
                BodyLimit(0),
                straumr_server::web::Handler::blocking(move |_| {
                    let reply = Reply::writer(FinalStatus::OK, None, move |out| {
                        made((0..1 << 16).try_for_each(|_| out.write_all(&[b'x'; 1024])))
                    });
                    if filtered {
                        reply.filter_body(Tail(Ok(b""), Arc::default()))
                    } else {
                        reply
                    }
                }),
            );
            let listener = TcpListener::loopback();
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
            let first = support::next(&events);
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
            assert_eq!(
                straumr_test_wait::joined("server", patience(), serving).survivors(),
                0
            );
            assert!(without_the_end(events).is_empty());
        }
    }
}

/// A driver of one connection hands its end over, and tells the rest.
#[test]
fn a_standalone_driver_says_what_it_answered_and_returns_what_it_could_not() {
    let wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Err::<Response, _>(io::Error::other("test failure"))
        }),
    );
    let (tx, events) = mpsc::sync_channel(8);
    let sink = EventSink::new(tx);
    let mut stream = crate::script::Wire(Memory::new(wire));
    stream.0.breaks_after = 1;
    let mut info = ContextInfo::default();
    let id = straumr_server::ConnectionId::next();
    info.connection.id = Some(id);
    info.connection.listener = straumr_server::ListenerId(3);
    let ended = web::serve_connection(stream, &app, Config::default(), info, sink.clone().into());
    let ended: ConnectionError = ended.err().unwrap();
    assert_eq!(ended.phase, Phase::Response);
    assert_eq!(ended.cause, FailureCause::Transport);
    assert_eq!(io::Error::from(ended).kind(), ErrorKind::ConnectionReset);
    // Both requests were answered with a 500, though the second got none of it.
    for _ in 0..2 {
        assert!(matches!(
            events.try_recv().unwrap(),
            ListenerEvent::Failure {
                info:straumr_server::ConnectionInfo{id:Some(got),listener:straumr_server::ListenerId(3),..},
                phase: Phase::Handler,
                cause: FailureCause::Application,
                ..
            } if got==id
        ));
    }
    assert!(events.try_recv().is_err());

    let mut stream = crate::script::Wire(Memory::new(b"GET /\xff"));
    stream.0.breaks_after = 0;
    let config = blocking::Config::default();
    let handler = |_: &straumr_server::RequestHead<'_>| -> Decision { panic!("no request") };
    let info = straumr_server::ConnectionInfo {
        id: Some(straumr_server::ConnectionId::next()),
        listener: straumr_server::ListenerId(4),
        peer: straumr_server::Peer::Unix,
    };
    let ended = blocking::serve_connection(stream, config, info, sink, handler).unwrap_err();
    assert_eq!(ended.phase, Phase::Response);
    let event = events.try_recv().unwrap();
    assert!(
        matches!(
            event,
            ListenerEvent::Failure {
                info:straumr_server::ConnectionInfo{id:got,listener:straumr_server::ListenerId(4),peer:straumr_server::Peer::Unix},
                phase: Phase::Head,
                cause: FailureCause::Peer(peer),
                ..
            } if got==info.id && !matches!(peer, straumr_server::HttpRule::OverLimit(_))
        ),
        "{event:?}"
    );
    // The last sink went with that.
    assert!(events.recv().is_err());
}

/// A receiver hears the end of the server, not of what an application keeps.
#[test]
fn nothing_an_application_keeps_holds_the_channel_open() {
    for &driver in crate::drivers::WebListener::ALL {
        let tokio = driver == crate::drivers::WebListener::TokioServer;
        let kept = Arc::new(Mutex::new(Vec::new()));
        let keep = Arc::clone(&kept);
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/ok",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |req| {
                keep.lock().unwrap().push(req);
                async { ok() }
            }),
        );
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
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| -> Response {
            entered.send(()).unwrap();
            gate.lock().unwrap().recv().unwrap();
            panic!("test handler panic")
        }),
    );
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
            let done = runtime::serve_connection(
                runtime::Opening::new(config).cleartext(stream),
                &app,
                info,
                EventSink::new(tx).into(),
            );
            done.await.map(drop)
        });
        straumr_test_wait::eventually_async("the handler", async || running.try_recv().is_ok())
            .await;
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
    });
    assert!(events.try_recv().is_err());
    release.send(()).unwrap();
    assert!(matches!(
        events.recv_timeout(patience()).unwrap(),
        ListenerEvent::Panicked {
            phase: Phase::Handler,
            ..
        }
    ));
    let end = events.recv_timeout(patience());
    assert!(matches!(end, Err(mpsc::RecvTimeoutError::Disconnected)));
}

/// The stream is elsewhere by then, with the slot, and nobody unwinds there.
#[test]
fn a_panic_of_an_upgrade_is_reported_wherever_its_stream_is() {
    for parked in [false, true] {
        let (lend, lent) = mpsc::channel();
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::blocking(move |_| {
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
            }),
        );
        let listener = TcpListener::loopback();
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
        let stream = lent.recv_timeout(patience()).unwrap();
        assert!(matches!(
            support::next(&events),
            ListenerEvent::Panicked {
                info: straumr_server::ConnectionInfo { id: Some(_), .. },
                phase: Phase::Upgrade,
                ..
            }
        ));
        drop(stream);
        stop.shutdown();
        assert_eq!(
            straumr_test_wait::joined("server", patience(), serving).survivors(),
            0
        );
        assert!(without_the_end(events).is_empty(), "reported twice");
    }
}

/// A request holds up the drain, and the receiver hears before it is over that
/// nobody is let in any more.
#[cfg(target_os = "linux")]
#[test]
fn a_fatal_accept_error_is_told_before_the_drain_ends() {
    for &driver in crate::drivers::WebListener::ALL {
        let tokio = driver == crate::drivers::WebListener::TokioServer;
        let (started, running) = mpsc::channel();
        let (finish, finished) = mpsc::channel::<()>();
        let finished = Mutex::new(finished);
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::blocking(move |_| {
                started.send(()).unwrap();
                finished.lock().unwrap().recv_timeout(patience()).unwrap();
                ok()
            }),
        );
        let listener = TcpListener::loopback();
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
                    server.admission.drain_timeout = straumr_base::time::Timeout::After(BEYOND);
                    server.tcp(listener, std::future::pending()).await.map(drop)
                })
            } else {
                let mut server = web::blocking::Server::new(app)
                    .tcp(listener)
                    .with_events(tx);
                server.admission.drain_timeout = straumr_base::time::Timeout::After(BEYOND);
                server.serve().map(drop)
            }
        });
        let mut peer = connect(addr);
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .unwrap();
        running.recv_timeout(patience()).unwrap();
        // A listener that was shut down is none any more, and accepts nothing.
        socket2::SockRef::from(&handle)
            .shutdown(Shutdown::Both)
            .unwrap();
        let event = support::next(&events);
        assert!(
            matches!(
                event,
                ListenerEvent::AcceptFailed {
                    listener: straumr_server::ListenerId(0),
                    ref error,
                } if error.kind() == ErrorKind::InvalidInput
            ),
            "{event:?}"
        );
        assert!(!serving.is_finished());
        finish.send(()).unwrap();
        let ended = straumr_test_wait::joined("server", patience(), serving).unwrap_err();
        assert_eq!(ended.kind(), ErrorKind::InvalidInput);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_broken_listener_leaves_the_others_serving() {
    for &driver in crate::drivers::WebListener::ALL {
        let tokio = driver == crate::drivers::WebListener::TokioServer;
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async { ok() }),
        );
        let listeners = [(); 2].map(|()| TcpListener::loopback());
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
                    server
                        .tcp(listeners, std::future::pending())
                        .await
                        .map(drop)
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
            let event = support::next(&events);
            assert!(
                matches!(event, ListenerEvent::AcceptFailed { listener, .. } if listener.0 == index),
                "{event:?}"
            );
        }
        let ended = straumr_test_wait::joined("server", patience(), serving).unwrap_err();
        let failure = straumr_server::blocking::ServeFailure::of(&ended).unwrap();
        assert_eq!(failure.error.kind(), ended.kind());
        assert_eq!(failure.drain.reason(), straumr_server::DrainReason::Clean);
        assert_eq!(failure.drain.survivors(), 0);
        let ended = failure
            .error
            .get_ref()
            .unwrap()
            .downcast_ref::<straumr_server::ListenerError>();
        assert_eq!(ended.unwrap().listener().0, 1);
        assert!(without_the_end(events).is_empty(), "reported twice");
    }
}

/// A stop comes while the upload is waited for, and so does the end of the
/// connection's time.
#[test]
fn what_ends_an_upload_names_its_phase() {
    for (total, expected) in [
        (
            straumr_base::time::Timeout::Off,
            (Phase::Body, FailureCause::Cancelled(Cancelled::Forced)),
        ),
        (
            straumr_base::time::Timeout::After(SHORT),
            (
                Phase::Connection,
                FailureCause::Cancelled(Cancelled::ConnectionDeadline),
            ),
        ),
    ] {
        let upload = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n";
        let listener = TcpListener::loopback();
        let mut peer = connect(listener.local_addr().unwrap());
        peer.write_all(upload).unwrap();
        let (tx, events) = mpsc::sync_channel(8);
        let (entered, reading) = mpsc::channel();
        let mut app = App::default();
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(9),
            straumr_server::web::Handler::blocking(move |req| {
                entered.send(()).unwrap();
                req.body().blocking().collect(BodyLimit(9)).map(|_| ok())
            }),
        );
        let failed = if total != straumr_base::time::Timeout::Off {
            // The standalone driver has nobody to stop it.
            let mut config = Config::default();
            let clock = HandClock::new();
            config.transport.connection_timeout = total;
            config.transport.clocks.monotonic = Some(clock.handle());
            // This thread is the connection's.
            let ends = thread::spawn(move || {
                let begun = reading.recv_timeout(patience());
                clock.advance(total.expect("finite test budget"));
                begun.expect("it was the upload that ended");
            });
            let stream = blocking::Socket::new(listener.accept().unwrap().0).unwrap();
            let info = ContextInfo::default();
            let ended =
                web::serve_connection(stream, &app, config, info, EventSink::new(tx).into());
            let ended = ended.err().unwrap();
            straumr_test_wait::joined("ends", patience(), ends);
            (ended.phase, ended.cause)
        } else {
            let server = web::blocking::Server::new(app)
                .tcp(listener)
                .with_events(tx);
            let stop = server.shutdown_handle();
            let serving = thread::spawn(move || server.serve().unwrap());
            reading.recv_timeout(patience()).unwrap();
            // An abort before the read has got as far as the socket ends it as well.
            // real-time: nothing tells when it has.
            thread::sleep(SHORT);
            stop.abort();
            straumr_test_wait::joined("server", patience(), serving);
            let (failed, end) = split(events.iter());
            assert_eq!(end, [End::Forced, End::Drained]);
            let failed = failures(failed);
            assert_eq!(failed.len(), 1, "{failed:?}");
            (failed[0].0, failed[0].1)
        };
        assert_eq!(failed, expected);
        let end = events.recv_timeout(patience());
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
    inner.routes.add(
        Method::GET,
        "/ok",
        BodyLimit(9),
        straumr_server::web::Handler::future(move |_| {
            let entered = entered.clone();
            async move {
                Reply::writer(FinalStatus::OK, None, move |_| {
                    entered.send(()).unwrap();
                    panic!("test producer panic")
                })
            }
        }),
    );
    let inner = Arc::new(inner);
    let mut app = App::default();
    let (tx, kept) = mpsc::channel();
    app.routes.layer(move |req, next| {
        let tx = tx.clone();
        async move {
            let reader = next.run(req).await.into_reader();
            tx.send(reader.map(|r| Box::new(r) as Box<dyn std::any::Any + Send>))
                .unwrap();
            ok()
        }
    });
    app.routes.add(
        Method::GET,
        "/ok",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let inner = Arc::clone(&inner);
            async move {
                let head = head("GET /ok");
                inner.call(Request::new(head, Vec::new()).unwrap()).await
            }
        }),
    );
    let (events, reports) = mpsc::sync_channel(8);
    let id = straumr_server::ConnectionId::next();
    let info = ContextInfo {
        connection: straumr_server::ConnectionInfo {
            id: Some(id),
            ..Default::default()
        },
        ..ContextInfo::default()
    };
    let wire = crate::script::Wire(Memory::new(GET.as_bytes()));
    web::serve_connection(
        wire,
        &app,
        Config::default(),
        info,
        EventSink::new(events).into(),
    )
    .unwrap();
    // Nobody would run it for a reader that has left.
    running.recv_timeout(patience()).unwrap();
    // The reader is told of the panic if it asks, and the channel if it goes.
    drop(kept.recv().unwrap());
    let event = reports.recv_timeout(patience()).unwrap();
    assert!(
        matches!(event, ListenerEvent::Panicked { info, .. } if info.id==Some(id)),
        "{event:?}"
    );
    let end = reports.recv_timeout(patience());
    assert!(matches!(end, Err(mpsc::RecvTimeoutError::Disconnected)));
}

/// The writes of a reply with this many bytes, on both servers.
fn writes(length: usize) -> [Vec<usize>; 2] {
    let body = vec![b'x'; length];
    let wire = crate::script::Wire(Memory::new(
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    ));
    let out = Arc::clone(&wire.0.out);
    let sizes = |out: &Mutex<Vec<Vec<u8>>>| {
        let out = out.lock().unwrap();
        let all = out.concat();
        let at = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(all.len() == at + 4 + length && all[at + 4..].iter().all(|b| *b == b'x'));
        out.iter().map(Vec::len).collect::<Vec<_>>()
    };
    let mut app = App::default();
    let reply = ok().body(body.clone());
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let reply = reply.clone();
            async { reply }
        }),
    );
    let info = ContextInfo::default();
    web::serve_connection(wire, &app, Config::default(), info, Default::default()).unwrap();
    let web = sizes(&out);

    let wire = crate::script::Wire(Memory::new(
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    ));
    let out = Arc::clone(&wire.0.out);
    let config = blocking::Config::default();
    blocking::serve_connection(
        wire,
        config,
        straumr_server::ConnectionInfo::default(),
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

/// Events nobody has room for are counted, and hold up nobody.
#[test]
fn what_finds_no_room_is_counted_on_tokio_too() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/ok",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Err::<Response, _>(io::Error::other("test failure"))
        }),
    );
    let (tx, events) = mpsc::sync_channel(1);
    let server = runtime::Server::new(app).with_events(tx);
    let stats = server.stats();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let start = Instant::now();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let client = tokio::task::spawn_blocking(move || {
            for _ in 0..3 {
                ask(addr, GET.as_bytes(), false);
            }
        });
        let stop = async { client.await.unwrap() };
        server.tcp(listener, stop).await.unwrap();
    });
    assert!(start.elapsed() < patience());
    // Three failures, and that the server stops and has drained.
    assert_eq!(stats.dropped_events(), 5);
    let told: Vec<_> = events.iter().collect();
    assert!(
        matches!(told[..], [ListenerEvent::Listening { .. }]),
        "{told:?}"
    );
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
    let listener = TcpListener::loopback();
    let address = listener.local_addr().unwrap();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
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
        }),
    );
    let mut server = web::blocking::Server::new(app)
        .tcp(listener)
        .with_events(tx);
    server.config.transport.clocks.monotonic = Some(straumr_base::Shared::new(clock));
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
            parks.recv_timeout(patience()).unwrap();
            peer
        })
        .collect();
    // They have been called, and are about to be parked.
    // real-time: nothing tells that they are. Those that are not end the same.
    thread::sleep(SHORT);
    PANIC.store(true, Ordering::SeqCst);
    // It wakes the listener, which asks for the time. The socket of that one can be gone before
    // the connection is there, which is as good.
    let _another = std::net::TcpStream::connect_timeout(&address, patience());
    assert!(
        straumr_test_wait::end_of(serving, straumr_test_wait::patience())
            .unwrap()
            .is_err()
    );
    assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
    let (told, end) = split(events.try_iter());
    assert_eq!(end, [End::Forced]);
    let mut told: Vec<_> = told
        .into_iter()
        .map(|event| match event {
            ListenerEvent::Failure { info, cause, .. } => (info.id, cause),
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
