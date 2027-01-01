use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use straumr_server::blocking::{
    Config, Context, Decision, Disconnect, Monitoring, Server, serve_connection,
};
use straumr_server::{
    BodyLimit, InvalidSetting, ListenerEvent, Phase, ReceiveError, RequestHead, Response,
};
use straumr_test_host::{Peer, read_head};
use straumr_test_support::{HandClock, patience};

type Answer = Decision<fn(Result<Vec<u8>, ReceiveError>) -> Response>;
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

use crate::bind::Loopback as _;
use crate::support;

/// Whoever stops the server need not know of the channel, nor the other way round. The
/// listener tells all of it once it runs.
#[test]
fn a_stop_from_before_the_channel_is_told_in_order() {
    use support::End;
    let stop_and_abort: [(&[bool], &[End]); 3] = [
        (&[false], &[End::Stopping, End::Drained]),
        (&[true], &[End::Forced, End::Drained]),
        // The server finds both, and tells the one that it goes by.
        (&[false, true], &[End::Forced, End::Drained]),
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
        assert_eq!(server.with_events(tx).serve(echo).unwrap().survivors(), 0);
        // The handle is still there, and holds nothing open.
        let (rest, end) = support::split(events);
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
    Peer::loopback(addr)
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
    assert!(read_head(&mut stream).starts_with("HTTP/1.1 100 "));
    stream.write_all(b"one").unwrap();
    stream.write_all(GET).unwrap();
    stream.write_all(GET).unwrap();
    assert!(read_head(&mut stream).starts_with("HTTP/1.1 200 "));
    let mut body = [0; 3];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"one");
    assert!(read_head(&mut stream).starts_with("HTTP/1.1 200 "));
    assert!(read_head(&mut stream).starts_with("HTTP/1.1 200 "));
    stream.shutdown(Shutdown::Both).unwrap();

    if let Some(curl) = straumr_test_support::test_peer(straumr_test_support::HostTool::Curl) {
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
    straumr_test_support::joined("server", patience(), join);
}

/// A client that has sent some of its request at once, and says one more byte at a time. Each
/// takes [`PACE`](Self::PACE) of the clock.
struct Dripping<'a> {
    clock: Arc<HandClock>,
    start: &'a [u8],
    drip: u8,
    drips: &'a mut u32,
    out: &'a mut Vec<u8>,
}
impl Dripping<'_> {
    const PACE: Duration = Duration::from_millis(30);
    /// As many as fit into the time for them, the last of them just not.
    const MOST: u32 = 6;
}
impl crate::script::Script for Dripping<'_> {
    fn receive(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        if !self.start.is_empty() {
            return self.start.read(buf);
        }
        if !self.out.is_empty() {
            // It leaves with its answer.
            return Ok(0);
        }
        assert!(*self.drips < Self::MOST, "each byte has bought more time");
        *self.drips += 1;
        self.clock.advance(Self::PACE);
        buf[0] = self.drip;
        Ok(1)
    }
    fn send(&mut self, data: &[u8], _: straumr_base::time::Remaining) -> io::Result<usize> {
        self.out.extend_from_slice(data);
        Ok(data.len())
    }
}

#[test]
fn test_slow_head_and_body_use_total_deadlines() {
    let budget = Dripping::PACE * Dripping::MOST;
    for (start, drip) in [
        (&b"GET /"[..], b'a'),
        (
            &b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n"[..],
            b'b',
        ),
    ] {
        let clock = HandClock::new();
        let began = clock.time();
        let mut config = Config {
            exchange: straumr_server::ExchangeConfig {
                head_timeouts: straumr_server::HeadTimeouts {
                    head: straumr_base::time::Timeout::After(budget),
                    idle: None,
                },
                ..Default::default()
            },
            body_timeout: straumr_base::time::Timeout::After(budget),
            ..Config::default()
        };
        config.transport.clocks.monotonic = Some(clock.handle());
        let (mut drips, mut out) = (0, Vec::new());
        let stream = Dripping {
            clock: Arc::clone(&clock),
            start,
            drip,
            drips: &mut drips,
            out: &mut out,
        };
        let info = straumr_server::ConnectionInfo::default();
        let events = straumr_server::EventSink::default();
        // What it makes of the connection after its answer is not asked here.
        let _ended = serve_connection(crate::script::Wire(stream), config, info, events, echo);
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("HTTP/1.1 408 "), "{out}");
        assert_eq!(drips, Dripping::MOST);
        assert_eq!((clock.time() - began).unwrap(), budget);
    }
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
    straumr_test_support::joined("sender", patience(), sender);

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
    straumr_test_support::joined("server", patience(), join);
}

#[test]
fn test_connection_cap_and_shutdown_drain_deadline_under_load() {
    let config = Config {
        admission: straumr_server::Admission {
            max_connections: 1,
            drain_timeout: straumr_base::time::Timeout::After(Duration::from_millis(120)),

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
    waiting.recv_timeout(patience()).unwrap();
    let mut last = None;
    for total in 1..=8 {
        let mut excess = connect(addr);
        assert!(
            matches!(support::next(&rejection), ListenerEvent::Rejected { info:straumr_server::ConnectionInfo{id:Some(id),..}, total:n, .. } if total==n && last.replace(id).is_none_or(|old|id>old))
        );
        assert_eq!(excess.read(&mut [0]).unwrap(), 0);
    }
    let start = Instant::now();
    stop.shutdown();
    straumr_test_support::joined("server", patience(), join);
    assert!(start.elapsed() >= config.admission.drain_timeout.expect("finite test budget"));
    assert!(start.elapsed() < support::PROMPT);
    assert_eq!(active.read(&mut [0]).unwrap(), 0);
}

/// Every partial write costs time by the clock.
struct SlowWriter<'a> {
    part: usize,
    request: &'a [u8],
    clock: Arc<HandClock>,
}

impl crate::script::Script for SlowWriter<'_> {
    fn receive(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        self.request.read(buf)
    }
    fn send(&mut self, bytes: &[u8], left: straumr_base::time::Remaining) -> io::Result<usize> {
        let cost = Duration::from_millis(5);
        self.clock.advance(left.capped(cost));
        if left < cost.into() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(self.part.min(bytes.len()))
    }
}

#[test]
fn a_trickle_cannot_renew_the_write_deadline() {
    for (bounded, part) in [(false, 1), (true, 1), (false, 2048)] {
        let clock = HandClock::new();
        let stream = SlowWriter {
            part,
            request: GET,
            clock: Arc::clone(&clock),
        };
        let budget = Duration::from_millis(60);
        let mut config = Config::default();
        config.transport.write_timeout = straumr_base::time::Timeout::After(budget);
        if bounded {
            config.transport.connection_timeout = straumr_base::time::Timeout::After(budget / 2);
        }
        config.transport.clocks.monotonic = Some(clock.handle());
        let start = clock.time();
        let result = serve_connection(
            crate::script::Wire(stream),
            config,
            straumr_server::ConnectionInfo::default(),
            straumr_server::EventSink::default(),
            |_| -> Answer {
                Decision::Respond(Response::text(
                    straumr_server::FinalStatus::OK,
                    &"x".repeat(straumr_server::BLOCK * 4),
                ))
            },
        );
        if part > 1 {
            result.unwrap();
            assert!((clock.time() - start).unwrap() > budget * 2);
        } else if bounded {
            let error = result.unwrap_err();
            assert_eq!(error.phase, Phase::Connection);
            assert_eq!(
                error.cause,
                straumr_server::FailureCause::Cancelled(
                    straumr_server::Cancelled::ConnectionDeadline
                )
            );
            assert_eq!((clock.time() - start).unwrap(), budget / 2);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.phase, Phase::Response);
            assert_eq!(error.cause, straumr_server::FailureCause::Timeout);
            assert_eq!(error.error.kind(), io::ErrorKind::TimedOut);
            assert_eq!((clock.time() - start).unwrap(), budget);
        }
    }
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
    waiting.recv_timeout(patience()).unwrap();
    stop.shutdown();
    stream.write_all(b"one").unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    assert!(read_head(&mut stream).starts_with("HTTP/1.1 200 "));
    let mut body = Vec::new();
    stream.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"one");
    straumr_test_support::joined("server", patience(), join);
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
        assert!(read_head(&mut stream).starts_with(&format!("HTTP/1.1 {status} ")));
    }
    stop.shutdown();
    straumr_test_support::joined("server", patience(), join);
}

#[test]
fn monitoring_and_persistence_are_incompatible() {
    type Completion = fn(
        Result<Vec<u8>, ReceiveError>,
        &Context<'_>,
    ) -> Result<Response, straumr_server::Cancelled>;
    let mut config = Config::default();
    config.exchange.keep_alive = true;
    let monitoring = Monitoring::Disconnect(Disconnect::default());
    let fault = InvalidSetting::CancelWithKeepAlive;
    assert_eq!(config.validate_context(monitoring), Err(fault));
    let listening = Server::bind("127.0.0.1:0", config).unwrap();
    let error = listening
        .serve_with_context(monitoring, |_, _| -> Decision<Completion> {
            panic!("nothing is served")
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(InvalidSetting::of(&error), Some(fault));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_setting_that_cannot_be_used_is_found_in_the_error() {
    let handler = |_: &RequestHead<'_>| -> Answer { panic!("nothing is served") };
    let mut config = Config::default();
    config.transport.clocks.monotonic = Some(std::sync::Arc::new(
        straumr_host::TokioClock::try_current().unwrap(),
    ));
    let served = Server::bind("127.0.0.1:0", config.clone()).err().unwrap();
    let standalone = config.clone();
    let driven = serve_connection(
        crate::script::Wire(SlowWriter {
            part: 1,
            request: GET,
            clock: HandClock::new(),
        }),
        standalone,
        straumr_server::ConnectionInfo::default(),
        straumr_server::EventSink::default(),
        handler,
    )
    .unwrap_err();
    assert_eq!(driven.cause, straumr_server::FailureCause::Application);
    for error in [served, driven.error] {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let setting = InvalidSetting::of(&error);
        assert_eq!(setting, Some(InvalidSetting::BlockingClock));
    }
    #[cfg(feature = "stub")]
    {
        let error = straumr_server::stub::Stub::start_with_config(vec![], config).err();
        let setting = InvalidSetting::of(&error.unwrap());
        assert_eq!(setting, Some(InvalidSetting::BlockingClock));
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
            write_timeout: straumr_base::time::Timeout::After(Duration::from_millis(150)),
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
    let mut stream = Peer::connect_with_buffer(addr, 64 * 1024, patience());
    stream.write_all(GET).unwrap();
    // Require actual body progress before withholding further window space.
    assert!(read_head(&mut stream).starts_with("HTTP/1.1 200 "));
    stream.read_exact(&mut [0; 4096]).unwrap();
    // Read a little at a time while the response fills the transport buffers.
    for _ in 0..5 {
        stream.read_exact(&mut [0]).unwrap();
        // It takes about as long as the server has for its write.
        // real-time: the system runs out of room, and nothing tells when.
        thread::sleep(Duration::from_millis(30));
    }
    assert!(matches!(
        support::next(&finished),
        ListenerEvent::Failure {phase: straumr_server::Phase::Response,error,..} if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
    ));
    stop.shutdown();
    straumr_test_support::joined("server", patience(), join);
}

#[test]
fn combined_head_budget_is_split_invariant() {
    use straumr_http_core::{
        FieldSpan, LimitKind, Limits,
        h1::{ParseError, Parsed, ServerConn, ServerEvent, parse_request_head},
    };
    let wire = b"\r\nGET / HTTP/1.1\r\nHost: a\r\nX: b\r\n\r\nextra";
    let end = wire.len() - 5;
    for cap in [end - 1, end] {
        let limits = Limits::new()
            .try_with_max_head_bytes(straumr_http_core::ByteCount(cap))
            .unwrap();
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
                .try_with_max_start_line(straumr_http_core::ByteCount(size))
                .unwrap()
                .try_with_max_header_bytes(straumr_http_core::ByteCount(size))
                .unwrap()
                .try_with_max_head_bytes(straumr_http_core::ByteCount(size))
                .unwrap()
                .try_with_max_field_line(straumr_http_core::ByteCount(size))
                .unwrap()
                .with_max_body(BodyLimit(u64::MAX)),
            unknown_expectations: straumr_server::UnknownExpectations::Route,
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
    straumr_test_support::joined("server", patience(), join);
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
        assert!(read_head(&mut c).starts_with("HTTP/1.1 200 "));
        let mut tail = Vec::new();
        c.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
        drop(c);
        assert_eq!(
            straumr_test_support::joined("server", patience(), join).survivors(),
            0
        );
        assert_eq!(rx.iter().count(), 1);
        assert_eq!(stop.stats().connections().open, 0);
    }
}

#[test]
fn idle_partial_and_keep_alive_readers_wake_without_dispatch() {
    // Also when the stop leaves no time to say goodbye.
    for (drain, abort) in [
        (support::BEYOND, false),
        (Duration::ZERO, false),
        (support::BEYOND, true),
    ] {
        let server = Server::bind(
            "127.0.0.1:0",
            Config {
                exchange: straumr_server::ExchangeConfig {
                    keep_alive: true,
                    ..Default::default()
                },
                admission: straumr_server::Admission {
                    drain_timeout: straumr_base::time::Timeout::After(drain),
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
        assert!(read_head(&mut clients[2]).starts_with("HTTP/1.1 200 "));
        assert_eq!(stop.stats().connections().open, 3);
        if abort || drain.is_zero() {
            // The client has the response before the server is done with it.
            support::until_open(&stop.stats(), 3, 1);
        }
        if abort {
            stop.abort();
        } else {
            stop.shutdown();
        }
        for mut c in clients {
            drop(c.write_all(GET));
            assert_eq!(support::until_over(&mut c), b"");
        }
        assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
        let left = straumr_test_support::joined("server", patience(), join);
        assert!(left.survivors() == 0 || abort || drain.is_zero());
        assert_eq!(rx.iter().count(), 1);
        // The server closed them itself, which is no failure of theirs.
        let failures = support::without_the_end(failures);
        assert!(failures.is_empty(), "{failures:?}");
    }
}

/// It has not failed if its time is up while nothing is asked of it, and has if a head has begun.
#[test]
fn the_time_of_a_connection_is_up_while_nothing_is_asked() {
    let total = Duration::from_secs(5);
    for (asked, begun) in [(false, false), (true, false), (true, true)] {
        let clock = HandClock::new();
        let mut config = Config::default();
        config.exchange.keep_alive = true;
        config.transport.connection_timeout = straumr_base::time::Timeout::After(total);
        config.transport.clocks.monotonic = Some(clock.handle());
        let (tx, events) = mpsc::sync_channel(8);
        let server = Server::bind("127.0.0.1:0", config).unwrap().with_events(tx);
        let addr = server.local_addr().unwrap();
        let stop = server.shutdown_handle();
        let serve = move || server.serve(echo).unwrap().survivors();
        let server = support::Running::on_thread(addr, stop, serve);
        let stats = server.stop.stats();
        let mut client = connect(addr);
        support::until_open(&stats, 1, 0);
        if asked {
            client.write_all(GET).unwrap();
            assert!(read_head(&mut client).starts_with("HTTP/1.1 "));
            support::until_open(&stats, 1, 1);
        }
        if begun {
            client.write_all(b"GET / HT").unwrap();
            support::until_open(&stats, 1, 0);
        }
        clock.advance(total);
        support::until_over(&mut client);
        support::until_open(&stats, 0, 0);
        server.finish();
        let told = support::without_the_end(events);
        assert_eq!(told.len(), usize::from(begun), "{asked} {told:?}");
        for event in told {
            let straumr_server::ListenerEvent::Failure { phase, cause, .. } = event else {
                panic!("{event:?}")
            };
            let over = straumr_server::Cancelled::ConnectionDeadline;
            let over = straumr_server::FailureCause::Cancelled(over);
            assert_eq!((phase, cause), (Phase::Connection, over));
        }
    }
}

#[test]
fn aborted_body_drops_completion_and_stuck_handler_is_counted() {
    use std::sync::Mutex;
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
                        hold.lock().unwrap().recv_timeout(patience()).unwrap();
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
        assert!(!rx.recv_timeout(patience()).unwrap());
        stop.abort();
        let survivors = straumr_test_support::joined("server", patience(), join);
        if stuck {
            assert_eq!(survivors.survivors(), 1);
            assert_eq!(
                stop.wait(straumr_base::time::Timeout::After(Duration::ZERO)),
                1
            );
            release.send(()).unwrap();
        }
        assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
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
            .with_listener(straumr_server::ListenerId(5))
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
    // It takes the one place, which the panic needs.
    let first = rx.recv_timeout(patience()).unwrap();
    assert!(
        matches!(first, ListenerEvent::Listening { .. }),
        "{first:?}"
    );
    let mut c = connect(addr);
    c.write_all(GET).unwrap();
    assert!(matches!(
        support::next(&rx),
        ListenerEvent::Panicked {
            info: straumr_server::ConnectionInfo {
                id: Some(_),
                listener: straumr_server::ListenerId(5),
                ..
            },
            phase: Phase::Handler,
            ..
        }
    ));
    assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
    for _ in 0..3 {
        let mut c = connect(addr);
        c.write_all(b"GET /other HTTP/1.1\r\nHost: a\r\n\r\n")
            .unwrap();
        assert!(read_head(&mut c).starts_with("HTTP/1.1 500 "));
        assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
    }
    stop.shutdown();
    straumr_test_support::joined("server", patience(), join);
    // Two failures, and that the server stops and has drained.
    assert_eq!(stop.stats().dropped_events(), 4);
    assert!(
        matches!(rx.recv().unwrap(),ListenerEvent::Failure{phase:Phase::Response,error,..} if error.get_ref().and_then(|e| e.downcast_ref::<straumr_server::UsageError>())==Some(&straumr_http_core::FieldRule::InvalidHeaderName.at(straumr_http_core::FieldSection::Response.field(0))))
    );
}

#[test]
fn early_close_signals_cap_after_half_close_and_bounds_slow_uploads() {
    let config = Config {
        transport: straumr_server::TransportConfig {
            linger_bytes: 8,
            linger_timeout: straumr_base::time::Timeout::After(support::BEYOND),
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
    assert_eq!(stop.stats().connections().open, 1);
    c.write_all(&[1; 4096]).unwrap();
    assert!(matches!(
        support::next(&rx),
        ListenerEvent::LingerLimit {
            info: straumr_server::ConnectionInfo {
                id: Some(_),
                peer: straumr_server::Peer::Tcp(_),
                listener: straumr_server::ListenerId(0),
            },
        }
    ));
    assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
    stop.shutdown();
    straumr_test_support::joined("server", patience(), join);
}

#[test]
fn force_ends_an_in_progress_write() {
    // Leave part of the body with the writer even after the client
    // takes the head and the first 4096 bytes.
    let (listener, addr) = support::loopback();
    #[expect(clippy::disallowed_methods, reason = "there is no peer yet")]
    socket2::SockRef::from(&listener)
        .set_send_buffer_size(1 << 16)
        .unwrap();
    let server = Server::from_listener(
        listener,
        Config {
            transport: straumr_server::TransportConfig {
                write_timeout: straumr_base::time::Timeout::After(Duration::from_secs(30)),
                ..Default::default()
            },
            ..Config::default()
        },
    )
    .unwrap();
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
    let mut c = Peer::connect_with_buffer(addr, 1 << 16, patience());
    c.write_all(GET).unwrap();
    assert!(read_head(&mut c).starts_with("HTTP/1.1 200 "));
    c.read_exact(&mut [0; 4096]).unwrap();
    stop.abort();
    assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
    straumr_test_support::joined("server", patience(), join);
    let mut failures = support::without_the_end(rx);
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
            linger_timeout: straumr_base::time::Timeout::After(support::BEYOND),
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
                upload.lock().unwrap().recv_timeout(patience()).unwrap();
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
    admitted.recv_timeout(patience()).unwrap();
    c.write_all(&[1; 4096]).unwrap();
    sent.send(()).unwrap();
    assert!(matches!(
        support::next(&rx),
        ListenerEvent::LingerLimit {
            info: straumr_server::ConnectionInfo {
                id: Some(_),
                peer: straumr_server::Peer::Tcp(_),
                listener: straumr_server::ListenerId(0),
            },
        }
    ));
    assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
    let mut out = Vec::new();
    match c.read_to_end(&mut out) {
        Ok(_) => {
            assert!(out.starts_with(b"HTTP/1.1 403 "));
            assert!(out.ends_with(b"\r\n\r\ndenied"));
        }
        Err(e) => {
            assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
        }
    }
    stop.shutdown();
    straumr_test_support::joined("server", patience(), join);
}

#[test]
fn listener_classifies_head_failures_even_with_empty_responses() {
    use straumr_server::{FailureCause, HeadErrors, Phase};
    let mut cfg = Config::default();
    cfg.exchange.head_errors = HeadErrors::Empty;
    cfg.exchange.head_timeouts.head =
        straumr_base::time::Timeout::After(Duration::from_millis(100));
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
        let event = support::next(&rx);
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
            assert!(
                matches!(cause, FailureCause::Peer(peer) if !matches!(peer, straumr_server::HttpRule::OverLimit(_)))
            );
        }
    }
    stop.shutdown();
    straumr_test_support::joined("server", patience(), join);
}

/// The system waits for the peer, and no clock can end that. So the driver looks at it.
#[test]
fn a_write_ends_by_a_clock_that_is_moved_by_hand() {
    use straumr_server::{ConnectionInfo, blocking::Socket};
    use straumr_test_support::watched;
    const HOUR: Duration = Duration::from_secs(3600);
    watched(patience(), || {
        let clock = HandClock::new();
        let mut config = Config::default();
        config.transport.write_timeout = straumr_base::time::Timeout::After(HOUR);
        config.transport.connection_timeout = straumr_base::time::Timeout::Off;
        config.transport.clocks.monotonic = Some(clock.handle());
        let listener = std::net::TcpListener::loopback();
        // A small window that stays so, or there may be room for it all.
        let address = listener.local_addr().unwrap();
        let mut peer = Peer::connect_with_buffer(address, 1 << 16, patience());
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
            // real-time: lets the write fill what the system keeps. Nothing tells when it is full.
            thread::sleep(Duration::from_millis(20));
            clock.advance(HOUR);
        }
        let error = straumr_test_support::joined("server", patience(), serving).unwrap_err();
        assert_eq!(error.phase, straumr_server::Phase::Response);
        assert_eq!(error.cause, straumr_server::FailureCause::Timeout);
        drop(peer);
    });
}
