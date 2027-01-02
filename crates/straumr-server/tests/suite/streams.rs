//! Replies from a stream of pieces, and the heartbeats of quiet event streams, on
//! every driver.
#![cfg(feature = "web")]
use crate::support;
use futures_lite::stream::{self, Stream, StreamExt as _};
use std::{
    io::{self, ErrorKind, Read, Write},
    pin::Pin,
    sync::mpsc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
#[cfg(feature = "tokio")]
use straumr_server::web::runtime;
use straumr_server::{
    BodyLimit, EventSink, FailureCause, FinalStatus, ListenerEvent, Method, NonZeroDuration, Phase,
    blocking,
    web::{self, App, BodyFilter, Config, ContextInfo, Reply, sse},
};
use straumr_test_host::Peer;
use straumr_test_wait::patience;
use support::BEYOND;
#[cfg(feature = "tokio")]
use tokio::io::AsyncWriteExt as _;

const SHORT: Duration = Duration::from_millis(100);
const EVENT: &str = "data: x\n\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Driver {
    WebServer,
    Web,
    #[cfg(feature = "tokio")]
    Tokio,
}
impl Driver {
    const ALL: &[Self] = &[
        Self::WebServer,
        Self::Web,
        #[cfg(feature = "tokio")]
        Self::Tokio,
    ];
}

fn config(
    silence: straumr_base::time::Timeout,
    heartbeat: impl Into<straumr_base::time::Timeout>,
) -> Config {
    let mut config = Config {
        silence,
        heartbeat: match heartbeat.into() {
            straumr_base::time::Timeout::After(t) => NonZeroDuration::new(t).unwrap().into(),
            straumr_base::time::Timeout::Off => straumr_base::time::Timeout::Off,
        },
        ..Config::default()
    };
    // Nothing else is to wake a thread in time for a heartbeat.
    config.transport.read_slice = NonZeroDuration::new(BEYOND).unwrap();
    config
}

/// The body one reply had on the wire, without the chunked framing if it had
/// that, whether it ended well, and what ended the connection.
fn get(
    driver: Driver,
    config: Config,
    reply: impl Fn() -> Reply + Send + Sync + 'static,
) -> (String, bool, Option<(FailureCause, ErrorKind)>) {
    get_seen(driver, config, reply, |_| {})
}
/// The same with a look at all there is of the body, whenever there is more.
fn get_seen(
    driver: Driver,
    config: Config,
    reply: impl Fn() -> Reply + Send + Sync + 'static,
    mut seen: impl FnMut(&str),
) -> (String, bool, Option<(FailureCause, ErrorKind)>) {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let reply = reply();
            async { reply }
        }),
    );
    let request = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let (info, events) = (ContextInfo::default(), EventSink::default());
    let mut out = Vec::new();
    let mut read = |peer: &mut Peer| {
        let mut block = [0; 4096];
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < patience(), "there is no end to it");
            let n = peer.read(&mut block).unwrap();
            if n == 0 {
                return;
            }
            out.extend_from_slice(&block[..n]);
            seen(&body(&out).0);
        }
    };
    let ended = if driver == Driver::WebServer {
        let (tx, events) = mpsc::sync_channel(8);
        let mut server = web::blocking::Server::new(app).with_events(tx);
        server.config = config;
        let running = crate::start(server);
        read(&mut running.send(request));
        running.finish();
        events.iter().find_map(|event| match event {
            ListenerEvent::Failure { cause, error, .. } => Some((cause, error.kind())),
            _ => None,
        })
    } else {
        let (mut peer, stream) = support::connection();
        peer.write_all(request).unwrap();
        let serving = std::thread::spawn(move || {
            #[cfg(feature = "tokio")]
            if driver == Driver::Tokio {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                return runtime.block_on(async {
                    stream.set_nonblocking(true).unwrap();
                    let stream = tokio::net::TcpStream::from_std(stream).unwrap();
                    let served = runtime::serve_connection(
                        runtime::Opening::new(config).cleartext(stream),
                        &app,
                        info,
                        events.into(),
                    );
                    let ended = served.await.err();
                    ended.map(|ended| (ended.cause, ended.error.kind()))
                });
            }
            let stream = blocking::Socket::new(stream).unwrap();
            let served = web::serve_connection(stream, &app, config, info, events.into());
            served.err().map(|ended| (ended.cause, ended.error.kind()))
        });
        read(&mut peer);
        straumr_test_wait::joined("server", patience(), serving)
    };
    let (body, whole) = body(&out);
    (body, whole, ended)
}
/// The body as far as it has arrived, and whether that is all of it.
fn body(out: &[u8]) -> (String, bool) {
    let out = str::from_utf8(out).unwrap();
    let Some((head, mut wire)) = out.split_once("\r\n\r\n") else {
        return (String::new(), false);
    };
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    let head = head.to_lowercase();
    if !head.contains("transfer-encoding: chunked") {
        let length = head.split("content-length: ").nth(1).unwrap();
        let length: usize = length.lines().next().unwrap().parse().unwrap();
        return (wire.to_owned(), wire.len() == length);
    }
    let mut body = String::new();
    while let Some((size, rest)) = wire.split_once("\r\n") {
        let size = usize::from_str_radix(size, 16).unwrap();
        if size == 0 {
            return (body, true);
        }
        let Some(rest) = rest.split_at_checked(size) else {
            break;
        };
        body.push_str(rest.0);
        let Some(next) = rest.1.strip_prefix("\r\n") else {
            break;
        };
        wire = next;
    }
    (body, false)
}

/// Has these, and nothing more ever.
fn stuck(pieces: &'static [&'static str]) -> impl Stream<Item = io::Result<&'static str>> {
    stream::iter(pieces)
        .copied()
        .map(Ok)
        .chain(stream::pending())
}
const SILENT: Option<(FailureCause, ErrorKind)> =
    Some((FailureCause::Application, ErrorKind::TimedOut));

fn beat() -> &'static str {
    std::str::from_utf8(sse::HEARTBEAT).unwrap()
}
/// Whether `body` is these events with one heartbeat or more before each, and
/// maybe others at the end.
fn beaten(mut body: &str, events: &[&str]) -> bool {
    let skip = |mut body| {
        let start = body;
        while let Some(rest) = str::strip_prefix(body, beat()) {
            body = rest;
        }
        (body, body.len() < start.len())
    };
    for event in events {
        let (rest, beats) = skip(body);
        let Some(rest) = rest.strip_prefix(event).filter(|_| beats) else {
            return false;
        };
        body = rest;
    }
    skip(body).0.is_empty()
}
const EVENTS: [&str; 3] = [EVENT, "data: y\r\n\r\n", "data: z\r\r"];
/// Get a reply whose source has the next event once the peer has seen a
/// heartbeat behind the last one.
fn led_by_heartbeats(
    driver: Driver,
    config: Config,
    reply: impl Fn(async_channel::Receiver<&'static str>) -> Reply + Send + Sync + 'static,
) -> String {
    let (tx, rx) = async_channel::unbounded();
    let mut tx = Some(tx);
    let mut events = EVENTS.iter();
    // The last event that was let go, and where to look for it.
    let (mut last, mut from) = ("", 0);
    let seen = |body: &str| {
        let Some(at) = body[from..].find(last) else {
            return;
        };
        let behind = from + at + last.len();
        if !body[behind..].contains(beat()) {
            return;
        }
        from = behind;
        last = events.next().copied().unwrap_or_default();
        match &tx {
            Some(tx) if !last.is_empty() => tx.try_send(last).unwrap(),
            _ => tx = None,
        }
    };
    let (body, whole, ended) = get_seen(driver, config, move || reply(rx.clone()), seen);
    assert!(whole && ended.is_none(), "{driver:?} {ended:?} {body:?}");
    body
}

#[test]
fn a_quiet_event_stream_goes_on_with_heartbeats() {
    for &driver in Driver::ALL {
        for (silence, heartbeat, interval) in
            [(BEYOND, SHORT, SHORT), (SHORT * 10, BEYOND, SHORT * 5)]
        {
            let mut config = config(straumr_base::time::Timeout::After(silence), heartbeat);
            // Let each heartbeat wake the source before silence expires,
            // even if the server thread gets no time on the machine.
            let clock = straumr_test_support::HandClock::new();
            config.transport.clocks.monotonic = Some(clock.handle());
            let _beats = clock.run_out(straumr_test_support::Wait::Each(interval), || true);
            let body = led_by_heartbeats(driver, config, |rx| Reply::sse_chunks(rx.map(Ok)));
            assert!(beaten(&body, &EVENTS), "{driver:?} {body:?}");
        }
    }
}

/// They are bytes like any others there, and the client gets what the filter
/// makes of them.
#[test]
fn heartbeats_go_through_the_filters() {
    struct Loud;
    impl BodyFilter for Loud {
        fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
            out.extend(data.iter().map(|byte| match byte {
                b'v' => b'V',
                byte => *byte,
            }));
            Ok(())
        }
    }
    let changed = beat().replace('v', "V");
    for &driver in Driver::ALL {
        let (tx, rx) = async_channel::unbounded();
        let mut tx = Some(tx);
        let seen = |out: &str| {
            assert!(!out.contains(beat()));
            if out.contains(&changed)
                && let Some(tx) = tx.take()
            {
                tx.try_send(EVENT).unwrap();
            }
        };
        let reply = move || Reply::sse_chunks(rx.clone().map(Ok)).filter_body(Loud);
        let (body, whole, ended) = get_seen(
            driver,
            config(straumr_base::time::Timeout::After(BEYOND), SHORT),
            reply,
            seen,
        );
        assert!(whole && ended.is_none());
        let body = body.replace(&changed, beat());
        assert!(beaten(&body, &[EVENT]), "{driver:?} {body:?}");
    }
}

/// What is written into the pipe may come in parts.
#[cfg(feature = "tokio")]
#[test]
fn a_pipe_has_heartbeats_between_events_only() {
    let (worker, started) = mpsc::channel();
    let body = led_by_heartbeats(
        Driver::Tokio,
        config(straumr_base::time::Timeout::After(BEYOND), SHORT),
        move |rx| {
            let (mut tx, reply) = runtime::sse();
            let writer = tokio::spawn(async move {
                while let Ok(event) = rx.recv().await {
                    for byte in event.bytes() {
                        tx.write_all(&[byte]).await.unwrap();
                        if byte == b':' {
                            // real-time: long enough for a heartbeat at the wrong place.
                            tokio::time::sleep(SHORT * 3).await;
                        }
                    }
                }
            });
            worker.send(writer).unwrap();
            reply
        },
    );
    // The runtime has ended, so the writer must be complete.
    let writer = started.recv_timeout(patience()).unwrap();
    futures_lite::future::block_on(writer).unwrap();
    assert!(beaten(&body, &EVENTS), "{body:?}");
}

#[test]
fn silence_still_ends_what_should_not_be_quiet() {
    struct Swallow;
    impl BodyFilter for Swallow {
        fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> io::Result<()> {
            Ok(())
        }
    }
    /// It promises a length, and the next one hides that again.
    struct Nine;
    impl BodyFilter for Nine {
        fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }
        fn length(&self, _: Option<u64>) -> Option<u64> {
            Some(9)
        }
    }
    struct Hide;
    impl BodyFilter for Hide {
        fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }
    }
    let quiet = |pieces| Reply::sse_chunks(stuck(pieces));
    for &driver in Driver::ALL {
        let silence = SHORT * 4;
        for case in 0..6 {
            let heartbeat = if case == 0 {
                straumr_base::time::Timeout::Off
            } else {
                straumr_base::time::Timeout::After(SHORT)
            };
            let (body, whole, ended) = get(
                driver,
                config(straumr_base::time::Timeout::After(silence), heartbeat),
                move || match case {
                    0 => quiet(&[EVENT]),
                    1 => quiet(&["data: x\n"]),
                    2 => quiet(&[EVENT]).filter_body(Swallow),
                    3 => quiet(&[]).filter_body(Nine).filter_body(Hide),
                    4 => quiet(&[]).filter_body(Nine),
                    _ => Reply::chunks(FinalStatus::OK, None, stuck(&[EVENT])),
                },
            );
            let expected = match case {
                1 => "data: x\n",
                2..=4 => "",
                _ => EVENT,
            };
            assert_eq!(body, expected, "{driver:?} {case}");
            assert!(!whole);
            assert_eq!(ended, SILENT, "{driver:?} {case}");
        }
    }
}

/// Neither an endless stream of nothing nor a heartbeat that is always due
/// keeps a driver from looking at the time.
#[test]
fn a_busy_source_that_says_nothing_is_silent() {
    for &driver in Driver::ALL {
        for case in 0..2 {
            let config = config(
                straumr_base::time::Timeout::After(SHORT),
                Duration::from_nanos(1),
            );
            let (body, whole, ended) = get(driver, config, move || match case {
                0 => Reply::chunks(FinalStatus::OK, None, stream::repeat_with(|| Ok(""))),
                _ => Reply::sse_chunks(stuck(&["data: x\n"])),
            });
            assert!(!whole);
            assert_eq!(body, ["", "data: x\n"][case], "{driver:?}");
            assert_eq!(ended, SILENT, "{driver:?} {case}");
        }
    }
}

/// A client that is gone is found by a heartbeat.
#[test]
fn a_heartbeat_notices_that_the_client_is_gone() {
    struct Quiet(mpsc::Sender<()>);
    impl futures_lite::AsyncRead for Quiet {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl Drop for Quiet {
        fn drop(&mut self) {
            let _heard = self.0.send(());
        }
    }
    let (tx, dropped) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let source = Quiet(tx.clone());
            async { Reply::sse(source) }
        }),
    );
    let (events_tx, events) = mpsc::sync_channel(8);
    let mut server = web::blocking::Server::new(app).with_events(events_tx);
    server.config = config(straumr_base::time::Timeout::Off, SHORT);
    let running = crate::start(server);
    let mut peer = running.send(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let mut out = Vec::new();
    while !String::from_utf8_lossy(&out).contains(beat()) {
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        out.extend(byte);
    }
    dropped.try_recv().unwrap_err();
    drop(peer);
    dropped.recv_timeout(patience()).unwrap();
    let failed = support::next(&events);
    assert!(
        matches!(
            failed,
            ListenerEvent::Failure {
                phase: Phase::Response,
                cause: FailureCause::Transport,
                ..
            }
        ),
        "{failed:?}"
    );
    running.finish();
}

#[test]
fn pieces_are_held_to_their_length() {
    let mismatch = Some((FailureCause::Application, ErrorKind::Other));
    for &driver in Driver::ALL {
        for (length, pieces, body, ended) in [
            (Some(6), &["ab", "", "cd", "ef"][..], "abcdef", None),
            (None, &["ab", "", "cd", ""][..], "abcd", None),
            (Some(0), &["", ""][..], "", None),
            // The last byte waits for the end.
            (Some(4), &["ab", "cd", "e"][..], "abc", mismatch),
            (Some(5), &["ab", "cd"][..], "abcd", mismatch),
            (Some(4), &["ab", "cd", "!"][..], "abc", mismatch),
            (None, &["ab", "!"][..], "ab", mismatch),
        ] {
            let (seen, whole, how) = get(driver, Config::default(), move || {
                let pieces = pieces.iter().map(|piece| match *piece {
                    "!" => Err(io::Error::other("test stream error")),
                    piece => Ok(piece.to_owned()),
                });
                Reply::chunks(FinalStatus::OK, length, stream::iter(pieces))
            });
            assert_eq!((&*seen, how), (body, ended), "{driver:?} {length:?}");
            assert_eq!(whole, ended.is_none(), "{driver:?} {length:?}");
        }
    }
}

/// A piece can be larger than a block.
#[test]
fn a_large_piece_goes_out_in_blocks() {
    for &driver in Driver::ALL {
        let (body, whole, ended) = get(driver, Config::default(), || {
            Reply::chunks(
                FinalStatus::OK,
                Some(100_001),
                stream::iter([Ok(vec![b'x'; 100_000]), Ok(vec![b'y'])]),
            )
        });
        assert!(whole && ended.is_none());
        assert_eq!(body, "x".repeat(100_000) + "y", "{driver:?}");
    }
}
