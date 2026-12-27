use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use straumr_server::blocking::{Config, Decision, Server, Stream, serve_connection};
use straumr_server::{
    BodyError, BodyLimit, FailureCause, InvalidSetting, ListenerEvent, Phase, RequestHead, Response,
};
use straumr_test_support::Peer;

type Answer = Decision<fn(Result<Vec<u8>, BodyError>) -> Response>;
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

mod lifecycle;

/// Whoever stops the server need not know of the channel, nor the other way round. The
/// listener tells all of it once it runs.
#[test]
fn a_stop_from_before_the_channel_is_told_in_order() {
    use lifecycle::End;
    let stop_and_abort: [(&[bool], &[End]); 3] = [
        (&[false], &[End::Stopping, End::Drained]),
        (&[true], &[End::Forced, End::Drained]),
        // Nobody was there to be cut off.
        (&[false, true], &[End::Stopping, End::Drained]),
    ];
    for (calls, expected) in stop_and_abort {
        let server = Server::bind("127.0.0.1:0", Config::default()).unwrap();
        let stop = server.shutdown_handle();
        for &abort in calls {
            if abort {
                stop.abort();
            } else {
                stop.shutdown();
            }
        }
        let (tx, events) = mpsc::sync_channel(8);
        assert_eq!(server.with_events(tx).serve(echo).unwrap(), 0);
        // The handle is still there, and holds nothing open.
        let (rest, end) = lifecycle::split(events);
        assert!(rest.is_empty(), "{rest:?}");
        assert_eq!(end, expected);
        stop.abort();
    }
}

fn echo(_: &RequestHead<'_>) -> Answer {
    Decision::ReadBody(|body| match body {
        Ok(bytes) => Response::new(straumr_server::FinalStatus::OK).body(bytes),
        Err(error) => Response::new(error.status()),
    })
}

fn connect(addr: std::net::SocketAddr) -> Peer {
    Peer::connect(addr, Duration::from_secs(3))
}

fn head(stream: &mut Peer) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        bytes.push(byte[0]);
    }
    bytes
}

#[test]
fn test_expect_keep_alive_and_curl() {
    let config = Config {
        exchange: straumr_server::ExchangeConfig {
            keep_alive: true,
            ..Default::default()
        },
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || {
        server
            .serve(|req| -> Answer {
                if req.method_str() == "GET" {
                    return Decision::Respond(Response::new(straumr_server::FinalStatus::OK));
                }
                echo(req)
            })
            .unwrap()
    });

    let mut stream = connect(addr);
    stream.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n").unwrap();
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 100 "));
    stream.write_all(b"one").unwrap();
    stream.write_all(GET).unwrap();
    stream.write_all(GET).unwrap();
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 200 "));
    let mut body = [0; 3];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"one");
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 200 "));
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 200 "));
    stream.shutdown(Shutdown::Both).unwrap();

    if let Some(curl) = straumr_test_support::test_peer("curl") {
        let output = curl
            .command()
            .args([
                "--silent",
                "--show-error",
                "--fail",
                "--noproxy",
                "*",
                "--http1.1",
                "--max-time",
                "3",
                "-H",
                "Expect: 100-continue",
                "--data-binary",
                "curl-body",
                &format!("http://{addr}/"),
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(&output.stdout, b"curl-body");
    }
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn test_slow_head_and_body_use_total_deadlines() {
    let config = Config {
        exchange: straumr_server::ExchangeConfig {
            head_timeouts: straumr_server::HeadTimeouts {
                head: Duration::from_millis(180),
                idle: None,
            },
            ..Default::default()
        },
        body_timeout: Duration::from_millis(180),
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || server.serve(echo).unwrap());

    for (prefix, drip) in [
        (&b"GET /"[..], b'a'),
        (
            &b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n"[..],
            b'b',
        ),
    ] {
        let mut stream = connect(addr);
        stream.write_all(prefix).unwrap();
        let mut sender = stream.try_clone().unwrap();
        let drip_thread = thread::spawn(move || {
            for _ in 0..25 {
                if sender.write_all(&[drip]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
        });
        let start = Instant::now();
        assert!(head(&mut stream).starts_with(b"HTTP/1.1 408 "));
        assert!(start.elapsed() < Duration::from_millis(600));
        // Its own side alone, which ends the drip. The server has closed the
        // other, and macOS refuses to shut that once more.
        stream.shutdown(Shutdown::Write).unwrap();
        drip_thread.join().unwrap();
    }
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn test_early_refusal_reaches_a_client_uploading_a_large_body() {
    let server = Server::bind("127.0.0.1:0", Config::default()).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || {
        server
            .serve(|_| -> Answer {
                Decision::Respond(Response::text(
                    straumr_server::FinalStatus::FORBIDDEN,
                    "denied",
                ))
            })
            .unwrap()
    });
    let mut stream = connect(addr);
    stream
        .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 524288\r\n\r\n")
        .unwrap();
    let mut writer = stream.try_clone().unwrap();
    let sender = thread::spawn(move || {
        for _ in 0..128 {
            writer.write_all(&[b'a'; 4096]).unwrap();
        }
        writer.shutdown(Shutdown::Write).unwrap();
    });
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 "));
    assert!(response.ends_with(b"\r\n\r\ndenied"));
    sender.join().unwrap();

    // A client may finish its entire upload before it looks for a refusal.
    let mut late = connect(addr);
    late.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 524288\r\n\r\n")
        .unwrap();
    late.write_all(&vec![b'x'; 524288]).unwrap();
    late.shutdown(Shutdown::Write).unwrap();
    response.clear();
    late.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 "));
    assert!(response.ends_with(b"\r\n\r\ndenied"));

    let mut expect = connect(addr);
    expect.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 524288\r\nExpect: 100-continue\r\n\r\n").unwrap();
    response.clear();
    expect.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 "));
    assert!(response.ends_with(b"\r\n\r\ndenied"));
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn test_connection_cap_and_shutdown_drain_deadline_under_load() {
    let config = Config {
        admission: straumr_server::Admission {
            max_connections: 1,
            drain_timeout: Duration::from_millis(120),

            max_pending: 0,
            ..straumr_server::Admission::default()
        },
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config.clone()).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (entered, waiting) = mpsc::channel();
    let (rejected, rejection) = mpsc::sync_channel(8);
    let join = thread::spawn(move || {
        server
            .with_events(rejected)
            .serve(move |req| {
                entered.send(()).unwrap();
                echo(req)
            })
            .unwrap();
    });
    let mut active = connect(addr);
    active
        .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n")
        .unwrap();
    waiting.recv_timeout(Duration::from_secs(2)).unwrap();
    let mut last = 0;
    for total in 1..=8 {
        let mut excess = connect(addr);
        assert!(
            matches!(lifecycle::next(&rejection, Duration::from_secs(2)), ListenerEvent::Rejected { id, total:n, .. } if total==n && id>std::mem::replace(&mut last, id))
        );
        assert_eq!(excess.read(&mut [0]).unwrap(), 0);
    }
    let start = Instant::now();
    stop.shutdown();
    join.join().unwrap();
    assert!(start.elapsed() >= config.admission.drain_timeout);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(active.read(&mut [0]).unwrap(), 0);
}

struct SlowWriter<'a> {
    request: &'a [u8],
}

impl Stream for SlowWriter<'_> {
    fn read_within(&mut self, buf: &mut [u8], _: Duration, _: Duration) -> io::Result<usize> {
        self.request.read(buf)
    }
    fn write_within(&mut self, _: &[u8], left: Duration) -> io::Result<usize> {
        let cost = Duration::from_millis(5);
        thread::sleep(left.min(cost));
        if left < cost {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(1)
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn test_slow_response_progress_does_not_refresh_write_deadline() {
    let stream = SlowWriter { request: GET };
    let config = Config {
        transport: straumr_server::TransportConfig {
            write_timeout: Duration::from_millis(60),
            ..Default::default()
        },
        ..Config::default()
    };
    let start = Instant::now();
    let error = serve_connection(
        stream,
        config,
        straumr_server::blocking::ConnectionInfo::default(),
        straumr_server::EventSink::default(),
        |_| -> Answer {
            Decision::Respond(Response::text(
                straumr_server::FinalStatus::OK,
                &"x".repeat(4096),
            ))
        },
    )
    .unwrap_err();
    assert_eq!(error.phase, Phase::Response);
    assert_eq!(error.error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn test_shutdown_drains_an_admitted_request() {
    let server = Server::bind("127.0.0.1:0", Config::default()).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (entered, waiting) = mpsc::channel();
    let join = thread::spawn(move || {
        server
            .serve(move |req| {
                entered.send(()).unwrap();
                echo(req)
            })
            .unwrap();
    });
    let mut stream = connect(addr);
    stream
        .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n")
        .unwrap();
    waiting.recv_timeout(Duration::from_secs(2)).unwrap();
    stop.shutdown();
    stream.write_all(b"one").unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 200 "));
    let mut body = Vec::new();
    stream.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"one");
    join.join().unwrap();
}

#[test]
fn test_unaccepted_expectation_and_oversize_never_send_continue() {
    let config = Config {
        exchange: straumr_server::ExchangeConfig {
            limits: straumr_server::Limits::new().with_max_body(BodyLimit(8)),
            ..Default::default()
        },
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || {
        server
            .serve(|_| -> Answer { panic!("rejected request reached the handler") })
            .unwrap()
    });
    for (length, expect, status) in [(1, "unknown", 417), (9, "100-continue", 413)] {
        let mut stream = connect(addr);
        write!(stream, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {length}\r\nExpect: {expect}\r\n\r\n").unwrap();
        assert!(head(&mut stream).starts_with(format!("HTTP/1.1 {status} ").as_bytes()));
    }
    stop.shutdown();
    join.join().unwrap();
}

/// Whichever way a setting comes in, the reason is found in the same way.
#[test]
fn a_setting_that_cannot_be_used_is_found_in_the_error() {
    let handler = |_: &RequestHead<'_>| -> Answer { panic!("nothing is served") };
    let config = Config {
        cancel_on_disconnect: true,
        ..Config::default()
    };
    let listening = Server::bind("127.0.0.1:0", config.clone()).unwrap();
    let served = listening.serve(handler).unwrap_err();
    let driven = serve_connection(
        SlowWriter { request: GET },
        config.clone(),
        straumr_server::blocking::ConnectionInfo::default(),
        straumr_server::EventSink::default(),
        handler,
    )
    .unwrap_err();
    assert_eq!(driven.cause, FailureCause::Application);
    for error in [served, driven.error] {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let setting = InvalidSetting::of(&error);
        assert_eq!(setting, Some(InvalidSetting::CancelWithoutContext));
    }
    #[cfg(feature = "stub")]
    {
        let error = straumr_server::stub::Stub::start_with_config(vec![], config).err();
        let setting = InvalidSetting::of(&error.unwrap());
        assert_eq!(setting, Some(InvalidSetting::CancelWithoutContext));
    }
    assert_eq!(
        InvalidSetting::of(&io::ErrorKind::InvalidInput.into()),
        None
    );
}

#[test]
fn test_tcp_backpressure_ends_the_response_write() {
    let config = Config {
        transport: straumr_server::TransportConfig {
            write_timeout: Duration::from_millis(150),
            ..Default::default()
        },
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (done, finished) = mpsc::sync_channel(8);
    let join = thread::spawn(move || {
        server
            .with_events(done)
            .serve(|_| -> Answer {
                Decision::Respond(
                    Response::new(straumr_server::FinalStatus::OK).body(vec![0; 16 * 1024 * 1024]),
                )
            })
            .unwrap();
    });
    // A small, fixed receive window. Windows tunes its own up to 16 MiB,
    // which with the sender's backlog takes the whole body in, and then the
    // write never waits at all.
    let mut stream = Peer::connect_with_buffer(addr, 64 * 1024, Duration::from_secs(3));
    stream.write_all(GET).unwrap();
    // Require actual body progress before withholding further window space.
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 200 "));
    stream.read_exact(&mut [0; 4096]).unwrap();
    // Read a little at a time while the response fills the transport buffers.
    for _ in 0..5 {
        stream.read_exact(&mut [0]).unwrap();
        thread::sleep(Duration::from_millis(30));
    }
    assert!(matches!(
        lifecycle::next(&finished, Duration::from_secs(2)),
        ListenerEvent::Failure {phase: straumr_server::Phase::Response,error,..} if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
    ));
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn combined_head_budget_is_split_invariant() {
    use straumr_http_core::{
        FieldSpan, LimitKind, Limits, ParseError, Parsed, ServerConn, ServerEvent,
        parse_request_head,
    };
    let wire = b"\r\nGET / HTTP/1.1\r\nHost: a\r\nX: b\r\n\r\nextra";
    let end = wire.len() - 5;
    for cap in [end - 1, end] {
        let limits = Limits::new().try_with_max_head_bytes(cap).unwrap();
        let mut fields = [FieldSpan::default(); 4];
        let parsed = parse_request_head(wire, &limits, &mut fields);
        if cap == end {
            assert!(matches!(parsed,Ok(Parsed::Complete{len,..}) if len==end));
        } else {
            let Err(ParseError::Peer(error)) = parsed else {
                panic!("{parsed:?}");
            };
            assert_eq!(error.limit(), Some(LimitKind::HeadBytes));
        }
        for split in 0..=wire.len() {
            let mut conn = ServerConn::with_limits(limits);
            assert_eq!(conn.feed(&wire[..split]), split);
            if split < cap {
                assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
                assert!(!conn.read_buf().is_empty());
                assert_eq!(conn.feed(&wire[split..]), wire.len() - split);
            }
            if cap == end {
                assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
            } else {
                let error = conn.poll().unwrap_err();
                assert_eq!(error.limit(), Some(LimitKind::HeadBytes));
            }
        }
    }
}

#[test]
fn large_declared_length_and_unknown_expectation_can_reach_application_policy() {
    let size = 64 * 1024;
    let config = Config {
        exchange: straumr_server::ExchangeConfig {
            limits: straumr_server::Limits::new()
                .try_with_max_start_line(size)
                .unwrap()
                .try_with_max_header_bytes(size)
                .unwrap()
                .try_with_max_head_bytes(size)
                .unwrap()
                .try_with_max_field_line(size)
                .unwrap()
                .with_max_body(BodyLimit(u64::MAX)),
            route_unknown_expectations: true,
            ..Default::default()
        },
        collection_limit: BodyLimit(256 * 1024 * 1024),
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || {
        server
            .serve(|head| -> Answer {
                assert!(head.has_unknown_expectation());
                assert_eq!(head.content_length(), Some(u64::MAX));
                let status = if head.method_str() == "GET" { 200 } else { 413 };
                Decision::Respond(
                    Response::new(straumr_server::FinalStatus::new(status).unwrap())
                        .header("x-protocol", "1")
                        .body(b"evidence".to_vec()),
                )
            })
            .unwrap()
    });
    for (method, status) in [("GET", 200), ("POST", 413)] {
        let mut c = connect(addr);
        write!(
            c,
            "{method} / HTTP/1.1\r\nHost: a\r\nExpect: odd\r\nX: {}\r\nContent-Length: {}\r\n\r\n",
            "a".repeat(60000),
            u64::MAX
        )
        .unwrap();
        let mut reply = String::new();
        c.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")));
        assert!(reply.contains("x-protocol: 1\r\n"));
        assert!(reply.ends_with("\r\n\r\nevidence"));
    }
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn shutdown_during_active_response_never_dispatches_pipeline_or_waits_for_idle() {
    for pipeline in [true, false] {
        let server = Server::bind(
            "127.0.0.1:0",
            Config {
                exchange: straumr_server::ExchangeConfig {
                    keep_alive: true,
                    ..Default::default()
                },
                ..Config::default()
            },
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let stop = server.shutdown_handle();
        let signal = stop.clone();
        let (tx, rx) = mpsc::channel();
        let join = thread::spawn(move || {
            server
                .serve(move |_| -> Answer {
                    tx.send(()).unwrap();
                    signal.shutdown();
                    Decision::Respond(Response::new(straumr_server::FinalStatus::OK))
                })
                .unwrap()
        });
        let mut c = connect(addr);
        c.write_all(&GET.repeat(if pipeline { 2 } else { 1 }))
            .unwrap();
        assert!(head(&mut c).starts_with(b"HTTP/1.1 200 "));
        let mut tail = Vec::new();
        c.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        drop(c);
        assert_eq!(join.join().unwrap(), 0);
        assert_eq!(rx.iter().count(), 1);
        assert_eq!(stop.active(), 0);
    }
}

#[test]
fn idle_partial_and_keep_alive_readers_wake_without_dispatch() {
    // Also when the stop leaves no time to say goodbye.
    for (drain, abort) in [
        (Duration::from_secs(30), false),
        (Duration::ZERO, false),
        (Duration::from_secs(30), true),
    ] {
        let server = Server::bind(
            "127.0.0.1:0",
            Config {
                exchange: straumr_server::ExchangeConfig {
                    keep_alive: true,
                    ..Default::default()
                },
                admission: straumr_server::Admission {
                    drain_timeout: drain,
                    ..Config::default().admission
                },
                ..Config::default()
            },
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let stop = server.shutdown_handle();
        let (tx, rx) = mpsc::channel();
        let (events, failures) = mpsc::sync_channel(8);
        let join = thread::spawn(move || {
            server
                .with_events(events)
                .serve(move |_| -> Answer {
                    tx.send(()).unwrap();
                    Decision::Respond(Response::new(straumr_server::FinalStatus::OK))
                })
                .unwrap()
        });
        let mut clients = [connect(addr), connect(addr), connect(addr)];
        clients[1].write_all(b"GET /").unwrap();
        clients[2].write_all(GET).unwrap();
        assert!(head(&mut clients[2]).starts_with(b"HTTP/1.1 200 "));
        assert_eq!(stop.active(), 3);
        if abort || drain.is_zero() {
            // The client has the response before the server is done with it.
            thread::sleep(Duration::from_millis(100));
        }
        if abort {
            stop.abort();
        } else {
            stop.shutdown();
        }
        for mut c in clients {
            drop(c.write_all(GET));
            assert!(matches!(c.read(&mut [0]), Ok(0) | Err(_)));
        }
        assert_eq!(stop.wait(Duration::from_secs(2)), 0);
        let left = join.join().unwrap();
        assert!(left == 0 || abort || drain.is_zero());
        assert_eq!(rx.iter().count(), 1);
        // The server closed them itself, which is no failure of theirs.
        let failures = lifecycle::without_the_end(failures);
        assert!(failures.is_empty(), "{failures:?}");
    }
}

#[test]
fn aborted_body_drops_completion_and_stuck_handler_is_counted() {
    use std::sync::{Arc, Mutex};
    for stuck in [false, true] {
        let server = Server::bind("127.0.0.1:0", Config::default()).unwrap();
        let addr = server.local_addr().unwrap();
        let stop = server.shutdown_handle();
        let (release, hold) = mpsc::channel();
        let hold = Arc::new(Mutex::new(hold));
        let (tx, rx) = mpsc::channel();
        let join = thread::spawn(move || {
            server
                .serve(move |_| {
                    tx.send(false).unwrap();
                    if stuck {
                        hold.lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(5))
                            .unwrap();
                    }
                    let tx = tx.clone();
                    Decision::ReadBody(move |_| {
                        tx.send(true).unwrap();
                        Response::new(straumr_server::FinalStatus::BAD_REQUEST)
                    })
                })
                .unwrap()
        });
        let mut c = connect(addr);
        c.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n")
            .unwrap();
        assert!(!rx.recv_timeout(Duration::from_secs(2)).unwrap());
        stop.abort();
        let survivors = join.join().unwrap();
        if stuck {
            assert_eq!(survivors, 1);
            assert_eq!(stop.wait(Duration::ZERO), 1);
            release.send(()).unwrap();
        }
        assert_eq!(stop.wait(Duration::from_secs(2)), 0);
        assert!(rx.recv().is_err());
    }
}

#[test]
fn panic_and_invalid_output_are_observable_and_release_capacity() {
    use straumr_server::Phase;
    let server = Server::bind(
        "127.0.0.1:0",
        Config {
            admission: straumr_server::Admission {
                max_connections: 1,

                max_pending: 0,
                ..straumr_server::Admission::default()
            },
            ..Config::default()
        },
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (tx, rx) = mpsc::sync_channel(1);
    let join = thread::spawn(move || {
        server
            .with_listener(5)
            .with_events(tx)
            .serve(|req| -> Answer {
                if req.path() == "/" {
                    panic!("worker panic");
                }
                Decision::Respond(
                    Response::new(straumr_server::FinalStatus::OK).header("invalid name", "x"),
                )
            })
            .unwrap()
    });
    let mut c = connect(addr);
    c.write_all(GET).unwrap();
    assert!(matches!(
        lifecycle::next(&rx, Duration::from_secs(2)),
        ListenerEvent::Panicked {
            id: 1..,
            listener: 5,
            phase: Phase::Handler,
            ..
        }
    ));
    assert_eq!(stop.wait(Duration::from_secs(2)), 0);
    for _ in 0..3 {
        let mut c = connect(addr);
        c.write_all(b"GET /other HTTP/1.1\r\nHost: a\r\n\r\n")
            .unwrap();
        assert!(head(&mut c).starts_with(b"HTTP/1.1 500 "));
        assert_eq!(stop.wait(Duration::from_secs(2)), 0);
    }
    stop.shutdown();
    join.join().unwrap();
    // Two failures, and that the server stops and has drained.
    assert_eq!(stop.dropped_events(), 4);
    assert!(
        matches!(rx.recv().unwrap(),ListenerEvent::Failure{phase:Phase::Response,error,..} if error.get_ref().and_then(|e| e.downcast_ref::<straumr_server::UsageError>())==Some(&straumr_server::UsageError::InvalidHeaderName))
    );
}

#[test]
fn early_close_signals_cap_after_half_close_and_bounds_slow_uploads() {
    let config = Config {
        transport: straumr_server::TransportConfig {
            linger_bytes: 8,
            linger_timeout: Duration::from_secs(2),
            ..Default::default()
        },
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (tx, rx) = mpsc::sync_channel(4);
    let join = thread::spawn(move || {
        server
            .with_events(tx)
            .serve(|_| -> Answer {
                Decision::Respond(Response::text(
                    straumr_server::FinalStatus::FORBIDDEN,
                    "denied",
                ))
            })
            .unwrap()
    });
    let mut c = connect(addr);
    c.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4096\r\n\r\n")
        .unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    assert!(out.ends_with(b"\r\n\r\ndenied"));
    assert_eq!(stop.active(), 1);
    c.write_all(&[1; 4096]).unwrap();
    assert!(matches!(
        lifecycle::next(&rx, Duration::from_secs(2)),
        ListenerEvent::LingerLimit {
            id: 1..,
            peer: straumr_server::Peer::Tcp(_),
            listener: 0,
        }
    ));
    assert_eq!(stop.wait(Duration::from_secs(1)), 0);
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn force_ends_an_in_progress_write() {
    let server = Server::bind(
        "127.0.0.1:0",
        Config {
            transport: straumr_server::TransportConfig {
                write_timeout: Duration::from_secs(30),
                ..Default::default()
            },
            ..Config::default()
        },
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (tx, rx) = mpsc::sync_channel(4);
    let join = thread::spawn(move || {
        server
            .with_events(tx)
            .serve(|_| -> Answer {
                Decision::Respond(
                    Response::new(straumr_server::FinalStatus::OK).body(vec![0; 32 * 1024 * 1024]),
                )
            })
            .unwrap()
    });
    let mut c = connect(addr);
    c.write_all(GET).unwrap();
    assert!(head(&mut c).starts_with(b"HTTP/1.1 200 "));
    c.read_exact(&mut [0; 4096]).unwrap();
    stop.abort();
    assert_eq!(stop.wait(Duration::from_secs(2)), 0);
    join.join().unwrap();
    let mut failures = lifecycle::without_the_end(rx);
    assert!(
        matches!(failures.remove(0), ListenerEvent::Failure{phase:straumr_server::Phase::Response,cause:straumr_server::FailureCause::Cancelled(straumr_server::Cancelled::Forced),error,..} if error.kind()==io::ErrorKind::ConnectionAborted)
    );
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn late_reader_after_upload_over_discard_limit() {
    use std::sync::Mutex;
    let config = Config {
        transport: straumr_server::TransportConfig {
            linger_bytes: 8,
            linger_timeout: Duration::from_secs(2),
            ..Default::default()
        },
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (tx, rx) = mpsc::sync_channel(2);
    let (start, admitted) = mpsc::channel();
    let (sent, upload) = mpsc::channel();
    let upload = Mutex::new(upload);
    let join = thread::spawn(move || {
        server
            .with_events(tx)
            .serve(move |_| -> Answer {
                start.send(()).unwrap();
                upload
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap();
                Decision::Respond(Response::text(
                    straumr_server::FinalStatus::FORBIDDEN,
                    "denied",
                ))
            })
            .unwrap()
    });
    let mut c = connect(addr);
    c.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4096\r\n\r\n")
        .unwrap();
    admitted.recv_timeout(Duration::from_secs(2)).unwrap();
    c.write_all(&[1; 4096]).unwrap();
    sent.send(()).unwrap();
    assert!(matches!(
        lifecycle::next(&rx, Duration::from_secs(2)),
        ListenerEvent::LingerLimit {
            id: 1..,
            peer: straumr_server::Peer::Tcp(_),
            listener: 0,
        }
    ));
    assert_eq!(stop.wait(Duration::from_secs(2)), 0);
    let mut out = Vec::new();
    match c.read_to_end(&mut out) {
        Ok(_) => {
            assert!(out.starts_with(b"HTTP/1.1 403 "));
            assert!(out.ends_with(b"\r\n\r\ndenied"));
            eprintln!("over-cap upload received the complete refusal");
        }
        Err(e) => {
            assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
            eprintln!("over-cap upload reset after {} bytes", out.len());
        }
    }
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn listener_classifies_head_failures_even_with_empty_responses() {
    use straumr_server::{FailureCause, HeadErrors, Phase};
    let mut cfg = Config::default();
    cfg.exchange.head_errors = HeadErrors::Empty;
    cfg.exchange.head_timeouts.head = Duration::from_millis(100);
    let (tx, rx) = mpsc::sync_channel(4);
    let server = Server::bind("127.0.0.1:0", cfg).unwrap().with_events(tx);
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || server.serve(echo).unwrap());
    for (request, partial) in [("GET / HTTP/1.1\r\n\r\n", false), ("GET /", true)] {
        let mut peer = connect(addr);
        peer.write_all(request.as_bytes()).unwrap();
        if !partial {
            peer.shutdown(Shutdown::Write).unwrap();
            let mut response = Vec::new();
            peer.read_to_end(&mut response).unwrap();
            assert!(response.starts_with(b"HTTP/1.1 400 "));
        }
        let event = lifecycle::next(&rx, Duration::from_secs(1));
        let ListenerEvent::Failure {
            phase: Phase::Head,
            cause,
            ..
        } = event
        else {
            panic!("{event:?}")
        };
        if partial {
            assert_eq!(cause, FailureCause::Timeout);
        } else {
            assert!(matches!(cause, FailureCause::Malformed(_)));
        }
    }
    stop.shutdown();
    join.join().unwrap();
}

/// The system waits for the peer, and no clock can end that. So the driver looks at it.
#[test]
fn a_write_ends_by_a_clock_that_is_moved_by_hand() {
    use straumr_server::blocking::{ConnectionInfo, Socket};
    use straumr_test_support::{HandClock, patience, watched};
    const HOUR: Duration = Duration::from_secs(3600);
    watched(patience(), || {
        let clock = HandClock::new();
        let mut config = Config::default();
        config.transport.write_timeout = HOUR;
        config.transport.connection_timeout = Duration::MAX;
        config.transport.clocks.monotonic = Some(clock.handle());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .unwrap();
        let socket = Socket::new(listener.accept().unwrap().0).unwrap();
        let (called, calls) = std::sync::mpsc::channel();
        let serving = std::thread::spawn(move || {
            serve_connection(
                socket,
                config,
                ConnectionInfo::default(),
                straumr_server::EventSink::default(),
                |_| {
                    called.send(()).unwrap();
                    // More than the system keeps for a peer.
                    let page = Response::new(straumr_server::FinalStatus::OK);
                    Answer::Respond(page.body(vec![1; 32 << 20]))
                },
            )
        });
        calls.recv().unwrap();
        while !serving.is_finished() {
            std::thread::sleep(Duration::from_millis(20));
            clock.advance(HOUR);
        }
        let error = serving.join().unwrap().unwrap_err();
        assert_eq!(error.phase, straumr_server::Phase::Response);
        assert_eq!(error.cause, straumr_server::FailureCause::Timeout);
        drop(peer);
    });
}
