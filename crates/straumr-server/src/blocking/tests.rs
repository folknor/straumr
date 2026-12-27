use super::*;
use crate::HeadErrors;
use std::io::Read;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const EXPECT: &[u8] =
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

// The script advances the same monotonic source the driver receives in Config.
use crate::clock::hand::{self, clocks, now as clock};

struct Script<'a> {
    input: &'a [u8],
    output: Vec<u8>,
    delay: [Duration; 3],
    read_size: usize,
    write_size: usize,
    finished: bool,
    finish_delay: Duration,
    attempts: Vec<Duration>,
}

impl<'a> Script<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            output: Vec::new(),
            delay: [Duration::ZERO; 3],
            read_size: usize::MAX,
            write_size: usize::MAX,
            finished: false,
            finish_delay: Duration::ZERO,
            attempts: Vec::new(),
        }
    }

    fn tick(&mut self, op: usize, budget: Duration) -> io::Result<()> {
        self.attempts.push(budget);
        hand::pass(self.delay[op].min(budget));
        if self.delay[op] > budget {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }
}

impl Stream for Script<'_> {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, left: Duration) -> io::Result<usize> {
        assert!(!buf.is_empty() && wait <= left);
        self.tick(0, wait)?;
        let cap = buf.len().min(self.read_size);
        self.input.read(&mut buf[..cap])
    }
    fn write_within(&mut self, data: &[u8], left: Duration) -> io::Result<usize> {
        self.tick(1, left)?;
        let n = data.len().min(self.write_size);
        self.output.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush_within(&mut self, left: Duration) -> io::Result<()> {
        self.tick(2, left)
    }
    fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
        hand::pass(self.finish_delay);
        self.finished = true;
        Ok(())
    }
}

type Answer = Decision<fn(Result<Vec<u8>, BodyError>, &Context<'_>) -> Result<Response, Cancelled>>;
fn driver(config: Config, start: Instant) -> Driver {
    Driver::new(config, start, None, Whose::default())
}
#[test]
fn only_disconnect_monitoring_uses_the_short_poll_interval() {
    let config = Config {
        cancel_on_disconnect: true,
        ..Config::default()
    };
    let driver = driver(config.clone(), Instant::now());
    assert_eq!(
        Context::new(&driver, false).wait_slice(),
        config.transport.read_slice.get()
    );
    assert_eq!(
        Context::new(&driver, true).wait_slice(),
        config.disconnect_poll_interval.get()
    );
}

fn reject(_: &RequestHead<'_>, _: &Context<'_>) -> Answer {
    Decision::Respond(Response::new(crate::FinalStatus::FORBIDDEN))
}

#[test]
fn partial_output_and_flush_share_one_deadline() {
    for (size, delay) in [(1, [ms(0), ms(3), ms(0)]), (999, [ms(0), ms(6), ms(5)])] {
        hand::set(Instant::now());
        let mut stream = Script::new(GET);
        stream.write_size = size;
        stream.delay = delay;
        let config = Config {
            transport: crate::TransportConfig {
                write_timeout: ms(10),
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        let result = driver(config, clock()).drive(&mut stream, &reject);
        assert_eq!(result.unwrap_err().error.kind(), io::ErrorKind::TimedOut);
        assert!(!stream.output.is_empty());
        if size == 1 {
            assert_eq!(stream.attempts[1..], [ms(10), ms(7), ms(4), ms(1)]);
        } else {
            assert_eq!(stream.attempts[1..], [ms(10), ms(4)]);
        }
    }
}

/// Drips share one budget, which the time before the connection is served
/// does not touch. That time counts against the connection's own.
#[test]
fn absolute_head_budget_includes_drips_and_starts_at_dispatch() {
    for (elapsed, total) in [(0, None), (10, None), (10, Some(ms(10)))] {
        let start = Instant::now();
        hand::set(start + ms(elapsed));
        let mut stream = Script::new(GET);
        stream.delay[0] = ms(3);
        stream.read_size = 1;
        let config = Config {
            exchange: crate::ExchangeConfig {
                head_timeouts: crate::HeadTimeouts {
                    head: ms(10),
                    idle: None,
                },
                ..Default::default()
            },
            transport: crate::TransportConfig {
                linger_timeout: ms(0),
                connection_timeout: total,
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        let result = driver(config, start).drive(&mut stream, &|_, _| -> Answer { panic!() });
        if total.is_none() {
            result.unwrap();
            assert_eq!(stream.attempts[..4], [ms(10), ms(7), ms(4), ms(1)]);
            assert!(stream.output.starts_with(b"HTTP/1.1 408 "));
            assert!(stream.finished);
        } else {
            assert_eq!(result.unwrap_err().error.kind(), io::ErrorKind::TimedOut);
            assert!(stream.attempts.is_empty());
        }
    }
}

/// A connection that timed out by itself is over. Nothing is tried again on it
/// and nobody gets an answer, even when a budget ends at the same moment.
#[test]
fn a_transport_timeout_is_not_the_drivers() {
    struct Dead<'a>(&'a [u8], Duration);
    impl Stream for Dead<'_> {
        fn read_within(&mut self, buf: &mut [u8], _: Duration, _: Duration) -> io::Result<usize> {
            if self.0.is_empty() {
                hand::pass(self.1);
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.0.read(buf)
        }
        fn write_within(&mut self, _: &[u8], _: Duration) -> io::Result<usize> {
            panic!("an answer on a dead connection")
        }
        fn flush_within(&mut self, _: Duration) -> io::Result<()> {
            panic!("an answer on a dead connection")
        }
        fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
            panic!("a goodbye on a dead connection")
        }
    }
    let upload = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\na";
    for input in [&b"GET /"[..], upload] {
        for late in [ms(0), ms(10)] {
            hand::set(Instant::now());
            let config = Config {
                exchange: crate::ExchangeConfig {
                    head_timeouts: crate::HeadTimeouts {
                        head: ms(10),
                        idle: None,
                    },
                    ..Default::default()
                },
                transport: crate::TransportConfig {
                    clocks: clocks(),
                    ..Default::default()
                },
                body_timeout: ms(10),
                ..Config::default()
            };
            let error = driver(config, clock())
                .drive(&mut Dead(input, late), &|_, _| -> Answer {
                    Decision::ReadBody(|_, _| panic!("nobody waits for this"))
                })
                .unwrap_err()
                .error;
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(!crate::exchange::phase_timeout(&error));
        }
    }
}

/// The handler may still answer an upload the stream has lost, if the stream
/// takes the answer. It is not read from again to discard the rest.
#[test]
fn a_stream_that_failed_a_read_is_not_read_again() {
    struct Half<'a>(&'a [u8], bool, Vec<u8>);
    impl Stream for Half<'_> {
        fn read_within(&mut self, buf: &mut [u8], _: Duration, _: Duration) -> io::Result<usize> {
            assert!(!self.1, "read again");
            if self.0.is_empty() {
                self.1 = true;
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.0.read(buf)
        }
        fn write_within(&mut self, data: &[u8], _: Duration) -> io::Result<usize> {
            self.2.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush_within(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
    }
    let input = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\na";
    let mut stream = Half(input, false, Vec::new());
    driver(Config::default(), Instant::now())
        .drive(&mut stream, &|_, _| -> Answer {
            Decision::ReadBody(|body, _| {
                assert!(matches!(body, Err(BodyError::Io(_))));
                Ok(Response::new(crate::FinalStatus::BAD_REQUEST))
            })
        })
        .unwrap();
    assert!(stream.1 && stream.2.starts_with(b"HTTP/1.1 400 "));
}

/// A time that is off never runs out, and neither does what waiting took off
/// it. The wait before a head has its own.
#[test]
fn a_budget_that_is_off_stays_off() {
    use crate::exchange::{Exchange, Head, UploadPump, UploadStep};
    hand::set(Instant::now());
    let mut conn = ServerConn::new();
    let head = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n";
    assert_eq!(conn.feed(head), head.len());
    assert!(matches!(conn.poll(), Ok(crate::ServerEvent::Request(_))));
    let mut pump = UploadPump::new(Deadline::NEVER, Duration::MAX, ms(10), false);
    #[cfg(feature = "web")]
    pump.waited(clock(), clock() + ms(5));
    assert!(matches!(
        pump.poll(&mut conn, clock()),
        Ok(UploadStep::Read(Deadline::NEVER, UploadLimit::Total))
    ));

    for (idle, first) in [
        (None, Deadline::after(clock(), ms(10))),
        (Some(Duration::MAX), Deadline::NEVER),
    ] {
        let config = crate::ExchangeConfig {
            head_timeouts: crate::HeadTimeouts { head: ms(10), idle },
            keep_alive: true,
            ..Default::default()
        };
        let (mut exchange, mut conn) = Exchange::new(config, &hand::clock());
        assert_eq!(conn.feed(GET), GET.len());
        assert!(matches!(exchange.poll(&mut conn), Ok(Head::Call(_))));
        let response = Response::new(crate::FinalStatus::NO_CONTENT);
        let mut out = Vec::new();
        conn.prepare_response(&response)
            .unwrap()
            .commit(None, &mut out);
        assert_eq!(exchange.finish(&conn, false, false, || true), None);
        while let Ok(Head::Again) = exchange.poll(&mut conn) {}
        let Ok(Head::Read(end)) = exchange.poll(&mut conn) else {
            panic!("the next head")
        };
        assert_eq!(end, first);
        assert_eq!(conn.feed(b"G"), 1);
        let Ok(Head::Read(end)) = exchange.poll(&mut conn) else {
            panic!("the next head")
        };
        assert_eq!(end, Deadline::after(clock(), ms(10)));
    }
}

/// The engine may not have room for it before it is polled.
#[test]
fn a_request_that_a_driver_still_holds_has_the_time_of_a_head() {
    use crate::exchange::{Exchange, Head};
    hand::set(Instant::now());
    let config = crate::ExchangeConfig {
        head_timeouts: crate::HeadTimeouts {
            head: ms(10),
            idle: Some(Duration::ZERO),
        },
        keep_alive: true,
        ..Default::default()
    };
    for begun in [true, false] {
        let (mut exchange, mut conn) = Exchange::new(config, &hand::clock());
        assert_eq!(conn.feed(GET), GET.len());
        assert!(matches!(exchange.poll(&mut conn), Ok(Head::Call(_))));
        let response = Response::new(crate::FinalStatus::NO_CONTENT);
        conn.respond(&response, &mut Vec::new()).unwrap();
        assert_eq!(exchange.finish(&conn, false, begun, || true), None);
        let expired = matches!(exchange.poll(&mut conn), Ok(Head::Failed(_)));
        assert_eq!(expired, !begun);
    }
}

/// Empty lines are no request: they extend nothing, whether they came with the
/// last request or later, and the peer is idle since that ended. The time for
/// a head starts with its first byte, or with the end of the last reply if that
/// byte was there.
#[test]
fn empty_lines_do_not_extend_the_time_between_requests() {
    use crate::exchange::{Exchange, Head};
    for (idle, along) in [
        (Some(ms(20)), ""),
        (Some(ms(20)), "\r\n"),
        (Some(ms(20)), "\r\nG"),
        (None, "\r\n"),
        (None, "G"),
    ] {
        hand::set(Instant::now());
        let config = crate::ExchangeConfig {
            head_timeouts: crate::HeadTimeouts { head: ms(10), idle },
            keep_alive: true,
            ..Default::default()
        };
        let (mut exchange, mut conn) = Exchange::new(config, &hand::clock());
        assert_eq!(exchange.idle_since(&conn), None);
        let wire = [GET, along.as_bytes()].concat();
        assert_eq!(conn.feed(&wire), wire.len());
        assert!(matches!(exchange.poll(&mut conn), Ok(Head::Call(_))));
        conn.respond(
            &Response::new(crate::FinalStatus::NO_CONTENT),
            &mut Vec::new(),
        )
        .unwrap();
        let end = clock();
        assert_eq!(exchange.finish(&conn, false, false, || true), None);
        // The time until it is polled again is the peer's as well.
        hand::set(end + ms(1));
        let mut read = |more: &[u8]| {
            assert_eq!(conn.feed(more), more.len());
            loop {
                match exchange.poll(&mut conn) {
                    Ok(Head::Again) => {}
                    Ok(Head::Read(deadline)) => {
                        return (deadline, exchange.idle_since(&conn));
                    }
                    _ => panic!("the next head"),
                }
            }
        };
        let begun = along.ends_with('G');
        let budget = idle.filter(|_| !begun).unwrap_or(ms(10));
        let first = (Deadline::after(end, budget), (!begun).then_some(end));
        assert_eq!(read(b""), first, "{idle:?} {along:?}");
        if begun {
            continue;
        }
        for more in [&b"\r"[..], b"\n", b"\r\n\r"] {
            hand::pass(ms(1));
            assert_eq!(read(more), first, "{idle:?} {along:?} {more:?}");
        }
        let start = if idle.is_some() { clock() } else { end };
        assert_eq!(read(b"\nG"), (Deadline::after(start, ms(10)), None));
    }
}

#[test]
fn interim_uses_body_budget_and_failed_interim_never_starts_final() {
    for slow in [false, true] {
        hand::set(Instant::now());
        let mut stream = Script::new(EXPECT);
        stream.delay = [ms(5), ms(4), ms(3)];
        if slow {
            stream.write_size = 1;
        }
        let config = Config {
            transport: crate::TransportConfig {
                linger_timeout: ms(0),
                clocks: clocks(),
                ..Default::default()
            },
            body_timeout: ms(10),
            ..Config::default()
        };
        let result = driver(config, clock()).drive(&mut stream, &|_, _| -> Answer {
            Decision::ReadBody(|body, _| {
                assert!(matches!(body, Err(BodyError::Timeout(UploadLimit::Total))));
                Ok(Response::new(crate::FinalStatus::REQUEST_TIMEOUT))
            })
        });
        if slow {
            assert_eq!(result.unwrap_err().error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(stream.output, b"HT");
        } else {
            result.unwrap();
            assert!(
                stream
                    .output
                    .starts_with(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 408 ")
            );
            assert_eq!(stream.attempts[1..4], [ms(10), ms(6), ms(3)]);
        }
    }
}

#[test]
fn outer_expiry_suppresses_completion_or_output() {
    for during_body in [false, true] {
        hand::set(Instant::now());
        let mut stream = Script::new(EXPECT);
        stream.delay[0] = ms(6);
        let config = Config {
            transport: crate::TransportConfig {
                connection_timeout: Some(ms(10)),
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        let result = driver(config, clock()).drive(&mut stream, &|_, _| -> Answer {
            if !during_body {
                hand::pass(ms(5));
            }
            Decision::ReadBody(|_, _| panic!("late completion"))
        });
        assert_eq!(result.unwrap_err().error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(stream.output.is_empty(), !during_body);
    }
}

#[test]
fn only_unread_input_lingers_within_both_caps_even_at_zero() {
    for (head, bytes, time, reads) in [
        (GET, 10, 10, 0),
        (EXPECT, 0, 10, 0),
        (EXPECT, 10, 0, 0),
        (EXPECT, 2, 10, 2),
        (EXPECT, 10, 3, 3),
    ] {
        let input = [head, b"abcdefghijkl"].concat();
        hand::set(Instant::now());
        let mut stream = Script::new(&input);
        stream.read_size = head.len();
        stream.delay[0] = ms(1);
        let config = Config {
            transport: crate::TransportConfig {
                linger_timeout: ms(time),
                linger_bytes: bytes,
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        // Restrict each discard to a byte for the time-cap case.
        let mut config = config;
        if time == 3 {
            stream.read_size = 1;
            config.exchange.head_timeouts.head = Duration::from_secs(1);
        }
        driver(config, clock()).drive(&mut stream, &reject).unwrap();
        assert!(stream.finished);
        assert_eq!(stream.input.len(), 12 - reads);
    }
}

#[test]
fn independent_collection_cap_and_bare_errors() {
    for input in [
        EXPECT,
        b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n",
    ] {
        hand::set(Instant::now());
        let mut stream = Script::new(input);
        let config = Config {
            transport: crate::TransportConfig {
                clocks: clocks(),
                ..Default::default()
            },
            collection_limit: BodyLimit(2),
            ..Config::default()
        };
        driver(config, clock())
            .drive(&mut stream, &|_, _| -> Answer {
                Decision::ReadBody(|body, _| {
                    assert!(matches!(body, Err(BodyError::TooLarge)));
                    Ok(Response::new(crate::FinalStatus::CONTENT_TOO_LARGE))
                })
            })
            .unwrap();
        assert!(stream.output.starts_with(b"HTTP/1.1 413 "));
    }
    for input in [&b"GET / HTTP/1.1\r\n\r\n"[..], b"GET /"] {
        hand::set(Instant::now());
        let mut stream = Script::new(input);
        let config = Config {
            exchange: crate::ExchangeConfig {
                head_errors: HeadErrors::Empty,
                ..Default::default()
            },
            transport: crate::TransportConfig {
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        driver(config, clock()).drive(&mut stream, &reject).unwrap();
        if input.ends_with(b"\n") {
            assert!(stream.output.starts_with(b"HTTP/1.1 400 "));
            assert!(stream.output.ends_with(b"\r\n\r\n"));
        } else {
            assert!(stream.output.is_empty());
        }
    }
}

#[test]
fn empty_policy_closes_on_partial_timeout_and_tiny_heads_still_detect_h2() {
    for input in [
        b"GET /".as_slice(),
        straumr_http_core::H2_PREFACE.as_slice(),
    ] {
        hand::set(Instant::now());
        let mut stream = Script::new(input);
        stream.read_size = 1;
        stream.delay[0] = ms(1);
        let config = Config {
            exchange: crate::ExchangeConfig {
                head_timeouts: crate::HeadTimeouts {
                    head: if input.len() == 5 { ms(3) } else { ms(100) },
                    idle: None,
                },
                limits: crate::Limits::new()
                    .try_with_max_start_line(16)
                    .unwrap()
                    .try_with_max_header_bytes(2)
                    .unwrap(),
                head_errors: HeadErrors::Empty,
                ..Default::default()
            },
            transport: crate::TransportConfig {
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        driver(config, clock()).drive(&mut stream, &reject).unwrap();
        assert!(stream.output.is_empty());
        assert_eq!(stream.input.len(), if input.len() == 5 { 2 } else { 0 });
    }
}

#[cfg(feature = "web")]
#[test]
fn standalone_web_socket_uses_one_connection_deadline() {
    use crate::web::drive::{Config, Wire};
    use futures_lite::future::block_on;

    let cfg = Config {
        transport: crate::TransportConfig {
            connection_timeout: Some(ms(10)),
            clocks: clocks(),
            ..Default::default()
        },
        ..Config::default()
    };
    let mut stream = Script::new(GET);
    stream.delay[0] = ms(6);
    let mut wire = transport::Socket::new(stream, &cfg, Whose::default());
    let request_budget = Deadline::after(clock(), ms(100));
    assert_eq!(block_on(wire.read(&mut [0], request_budget)).unwrap(), 1);
    let error = block_on(wire.read(&mut [0], request_budget)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn an_incomplete_request_never_reads_past_eof() {
    for input in [
        b"GET / HTTP/1.1\r\n".as_slice(),
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\na",
    ] {
        let mut stream = Script::new(input);
        driver(Config::default(), Instant::now())
            .drive(&mut stream, &|_, _| -> Answer {
                Decision::ReadBody(|body, _| {
                    assert!(matches!(
                        body,
                        Err(BodyError::Malformed(crate::PeerError::UnexpectedEof))
                    ));
                    Ok(Response::new(crate::FinalStatus::BAD_REQUEST))
                })
            })
            .unwrap();
        assert!(stream.output.starts_with(b"HTTP/1.1 400 "));
        assert!(stream.finished);
        // One read of the request, one EOF, one write and one flush.
        assert_eq!(stream.attempts.len(), 4);
    }
}

#[test]
fn half_close_never_outlives_the_write_or_connection_budget_unnoticed() {
    for total in [None, Some(ms(5))] {
        let mut stream = Script::new(GET);
        stream.finish_delay = ms(5);
        let config = Config {
            transport: crate::TransportConfig {
                clocks: clocks(),
                connection_timeout: total,
                write_timeout: ms(5),
                linger_timeout: Duration::ZERO,
                ..Default::default()
            },
            ..Config::default()
        };
        let driver = driver(config, clock());
        let failed = driver.drive(&mut stream, &reject).unwrap_err();
        assert!(stream.finished);
        if total.is_some() {
            assert_eq!(driver.io.current(), Phase::Connection);
            assert_eq!(
                failed.cause,
                crate::FailureCause::Cancelled(Cancelled::ConnectionDeadline)
            );
        } else {
            assert_eq!(driver.io.current(), Phase::Linger);
            assert_eq!(failed.cause, crate::FailureCause::Timeout);
        }
    }
}

/// A client that asks for something and whose end the test decides on.
struct Leaver<'a> {
    input: &'a [u8],
    /// What a read says once that is used up, or the end.
    then: Option<io::ErrorKind>,
    /// Gets the time there is for it.
    finish: &'a dyn Fn(Duration) -> io::Result<()>,
}
impl Stream for Leaver<'_> {
    fn read_within(&mut self, buf: &mut [u8], _: Duration, left: Duration) -> io::Result<usize> {
        match self.then {
            Some(kind) if self.input.is_empty() => {
                if kind == io::ErrorKind::WouldBlock {
                    hand::pass(left);
                }
                Err(kind.into())
            }
            _ => self.input.read(buf),
        }
    }
    fn write_within(&mut self, data: &[u8], _: Duration) -> io::Result<usize> {
        Ok(data.len())
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, left: Duration) -> io::Result<()> {
        (self.finish)(left)
    }
}
const GONE: [io::ErrorKind; 3] = [
    io::ErrorKind::NotConnected,
    io::ErrorKind::ConnectionReset,
    io::ErrorKind::BrokenPipe,
];
const UPLOAD: &[u8] = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n";

/// Nobody is owed anything by then, and which of these it is depends on who was first.
#[test]
fn a_goodbye_to_a_client_that_has_left_is_no_failure() {
    let serve = |input, then, finish: &dyn Fn(Duration) -> io::Result<()>| {
        let (tx, events) = mpsc::sync_channel(4);
        let sink = EventSink::new(tx);
        let stream = Leaver {
            input,
            then,
            finish,
        };
        let info = ConnectionInfo::default();
        let ended = serve_connection(stream, Config::default(), info, sink, |_| {
            Decision::<fn(_) -> Response>::Respond(Response::new(crate::FinalStatus::FORBIDDEN))
        });
        (ended.err(), events.try_iter().count())
    };
    for kind in GONE {
        let (ended, told) = serve(GET, None, &|_| Err(kind.into()));
        assert!(ended.is_none() && told == 0, "{ended:?}");
    }
    // Anything else has failed as before.
    let late = || straumr_time::over(io::ErrorKind::TimedOut.into());
    let denied = || io::ErrorKind::PermissionDenied.into();
    let others: [(&dyn Fn() -> io::Error, crate::FailureCause); 2] = [
        (&late, crate::FailureCause::Timeout),
        (&denied, crate::FailureCause::Transport),
    ];
    for (error, cause) in others {
        let (ended, told) = serve(GET, None, &|_| Err(error()));
        let ended = ended.unwrap();
        assert_eq!((ended.phase, ended.cause, told), (Phase::Linger, cause, 0));
    }
    // An upload that nobody wants, and whose client goes once it has its answer.
    for (then, failures) in [
        (io::ErrorKind::ConnectionReset, 0),
        (io::ErrorKind::UnexpectedEof, 0),
        (io::ErrorKind::PermissionDenied, 1),
    ] {
        let (ended, told) = serve(UPLOAD, Some(then), &|_| Ok(()));
        assert!(ended.is_none() && told == failures, "{then:?}: {told}");
    }
}

/// Neither the time that is up a moment later, nor what a stream of the application's calls its
/// error, is the end of this connection.
#[test]
fn only_its_own_time_ends_a_connection_that_discards() {
    /// Moves on between a read and whoever asks for the time next but one.
    struct Later(std::sync::atomic::AtomicUsize);
    impl Clock for Later {
        fn now(&self) -> Instant {
            let asked = &self.0;
            if asked.load(std::sync::atomic::Ordering::Relaxed) > 0
                && asked.fetch_sub(1, std::sync::atomic::Ordering::Relaxed) == 1
            {
                // This one is still in time.
                let now = hand::now();
                hand::pass(ms(1000));
                return now;
            }
            hand::now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_time::Sleep {
            Box::pin(std::future::pending())
        }
    }
    struct Reads(std::sync::Arc<Later>, fn() -> io::Error);
    impl Stream for Reads {
        fn read_within(&mut self, _: &mut [u8], _: Duration, _: Duration) -> io::Result<usize> {
            self.0.0.store(1, std::sync::atomic::Ordering::Relaxed);
            Err((self.1)())
        }
        fn write_within(&mut self, data: &[u8], _: Duration) -> io::Result<usize> {
            Ok(data.len())
        }
        fn flush_within(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
    }
    let gone: fn() -> io::Error = || io::ErrorKind::ConnectionReset.into();
    let other: fn() -> io::Error = || Cancelled::ConnectionDeadline.into();
    for (error, total, told) in [(gone, Some(ms(500)), 0), (other, None, 1)] {
        hand::set(Instant::now());
        let clock = std::sync::Arc::new(Later(0.into()));
        let config = Config {
            transport: crate::TransportConfig {
                connection_timeout: total,
                clocks: crate::Clocks {
                    monotonic: Some(std::sync::Arc::<Later>::clone(&clock)),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Config::default()
        };
        let (tx, events) = mpsc::sync_channel(4);
        let sink = EventSink::new(tx);
        let whose = Whose {
            events: sink.weak(),
            ..Whose::default()
        };
        let driver = Driver::new(config, hand::now(), None, whose);
        let mut stream = Reads(clock, error);
        driver.io.close(&mut stream, Goodbye::unread(true)).unwrap();
        assert_eq!(events.try_iter().count(), told);
    }
}

/// The rest of the upload does not come in time, which is told unless the server is on
/// its way out by then.
#[cfg(feature = "tls")]
#[test]
fn a_stop_excuses_what_goes_wrong_behind_the_goodbye() {
    use std::sync::Arc;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    for stop in [false, true] {
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = Arc::new(listener.accept().unwrap().0);
        let endpoint = endpoint::Endpoint::Tcp(socket, endpoint::Security::Plain);
        let (tx, events) = mpsc::sync_channel(4);
        let sink = EventSink::new(tx);
        let mut slot = Slot::register(endpoint, true);
        slot.whose.events = sink.weak();
        let slot = Arc::new(slot);
        hand::set(Instant::now());
        let config = Config {
            transport: crate::TransportConfig {
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        let driver = Driver::new(config.clone(), clock(), Some(&slot), Whose::default());
        let finish = |_| {
            if stop {
                slot.meet(listener::Fate::Stopped);
            }
            Ok(())
        };
        let mut stream = Leaver {
            input: UPLOAD,
            then: Some(io::ErrorKind::WouldBlock),
            finish: &finish,
        };
        driver.drive(&mut stream, &reject).unwrap();
        let told: Vec<_> = events.try_iter().collect();
        if stop {
            assert!(told.is_empty(), "{told:?}");
        } else {
            let [crate::ListenerEvent::Failure { phase, cause, .. }] = &told[..] else {
                panic!("{told:?}");
            };
            let expected = (Phase::Linger, crate::FailureCause::Timeout);
            assert_eq!((*phase, *cause), expected);
        }
    }
}

/// The client cannot tell that it has all of the reply before the connection ends. So a
/// failure of that is one of the reply, and has its time.
#[cfg(feature = "web")]
#[test]
fn an_end_that_a_reply_needs_fails_as_the_reply_does() {
    use crate::web::{App, Config, ContextInfo, Reply};
    let mut app = App::default();
    for method in [crate::Method::GET, crate::Method::POST] {
        app.route(method, "/", crate::BodyLimit(9), |_| async {
            Reply::reader(
                Response::new(crate::FinalStatus::OK),
                None,
                &b"all of it"[..],
            )
        });
    }
    let mut config = Config::default();
    config.transport.linger_timeout = ms(1000);
    config.transport.clocks = clocks();
    let serve = |input, finish: &dyn Fn(Duration) -> io::Result<()>| {
        let stream = Leaver {
            input,
            then: input
                .starts_with(b"POST")
                .then_some(io::ErrorKind::WouldBlock),
            finish,
        };
        hand::set(Instant::now());
        let (info, sink) = (ContextInfo::default(), EventSink::default());
        crate::web::serve_connection(stream, &app, config.clone(), info, sink).err()
    };
    let old = b"GET / HTTP/1.0\r\n\r\n";
    for kind in GONE {
        assert!(serve(GET, &|_| Err(kind.into())).is_none());
        let ended = serve(old, &|_| Err(kind.into())).unwrap();
        let cause = crate::FailureCause::Transport;
        assert_eq!((ended.phase, ended.cause), (Phase::Response, cause));
    }
    // Longer than there would be for a mere goodbye, but not for ever.
    let (given, done) = (Cell::new(Duration::ZERO), Cell::new(Instant::now()));
    let slow = |left| {
        given.set(left);
        hand::pass(ms(2000));
        done.set(clock());
        Ok(())
    };
    assert_eq!(serve(GET, &slow).unwrap().phase, Phase::Linger);
    assert_eq!(given.get(), ms(1000));
    assert!(serve(old, &slow).is_none());
    assert_eq!(given.get(), config.transport.write_timeout);
    let endless = |left| {
        hand::pass(left);
        Ok(())
    };
    let ended = serve(old, &endless).unwrap();
    let late = (Phase::Response, crate::FailureCause::Timeout);
    assert_eq!((ended.phase, ended.cause), late);
    // What is left of the upload has all of its time after that.
    let upload = b"POST / HTTP/1.0\r\nContent-Length: 9\r\n\r\n";
    assert!(serve(upload, &slow).is_none());
    assert_eq!(clock() - done.get(), ms(1000));
}

#[test]
fn a_zero_write_budget_never_counts_as_a_disconnect() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let socket = listener.accept().unwrap().0;
    socket.set_nonblocking(true).unwrap();
    let config = Config {
        cancel_on_disconnect: true,
        transport: crate::TransportConfig {
            write_timeout: Duration::ZERO,
            ..Default::default()
        },
        ..Config::default()
    };
    let mut driver = driver(config, Instant::now());
    driver.transport = Some(Transport::Plain(endpoint::Endpoint::Tcp(
        std::sync::Arc::new(socket),
        endpoint::Security::Plain,
    )));
    Context::new(&driver, true).check().unwrap();
}

/// The server ends the read of a head, and the worker comes to that an hour
/// late: past the time for the head, for the connection and for the drain.
#[cfg(feature = "tls")]
#[test]
fn a_head_that_the_server_gave_up_has_not_failed() {
    use listener::Fate;
    use std::sync::{Arc, mpsc::sync_channel};
    type Read = fn(&mut [u8]) -> io::Result<usize>;
    struct Called(Arc<Slot>, Option<Fate>, Read);
    impl Stream for Called {
        fn read_within(&mut self, buf: &mut [u8], _: Duration, _: Duration) -> io::Result<usize> {
            if let Some(fate) = self.1.take() {
                self.0.meet(fate);
            }
            hand::pass(Duration::from_secs(3600));
            (self.2)(buf)
        }
        fn write_within(&mut self, _: &[u8], _: Duration) -> io::Result<usize> {
            panic!("nobody is to be answered");
        }
        fn flush_within(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
    }
    fn part(buf: &mut [u8]) -> io::Result<usize> {
        buf[..5].copy_from_slice(b"GET /");
        Ok(5)
    }
    #[cfg(unix)]
    let [reset, dead]: [Read; 2] = [
        |_| Err(rustix::io::Errno::CONNRESET.into()),
        |_| Err(rustix::io::Errno::TIMEDOUT.into()),
    ];
    #[cfg(windows)]
    let [reset, dead]: [Read; 2] = [
        |_| Err(io::Error::from_raw_os_error(10054)),
        |_| Err(io::Error::from_raw_os_error(10060)),
    ];
    let config = Config {
        transport: crate::TransportConfig {
            connection_timeout: Some(Duration::from_secs(60)),
            clocks: clocks(),
            ..Default::default()
        },
        ..Config::default()
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let register = |events: &EventSink| {
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = Arc::new(listener.accept().unwrap().0);
        let endpoint = endpoint::Endpoint::Tcp(socket, endpoint::Security::Plain);
        let mut slot = Slot::register(endpoint, true);
        slot.whose.events = events.weak();
        Arc::new(slot)
    };
    for fate in [Fate::Stopped, Fate::Evicted, Fate::Forced] {
        let own: [Read; 4] = [
            |_| Ok(0),
            part,
            reset,
            |_| Err(io::ErrorKind::WouldBlock.into()),
        ];
        for (at, read) in own.into_iter().enumerate() {
            hand::set(Instant::now());
            let (tx, failures) = sync_channel(4);
            let events = EventSink::new(tx);
            let slot = register(&events);
            let driver = Driver::new(config.clone(), clock(), Some(&slot), Whose::default());
            let ended = driver.drive(&mut Called(slot, Some(fate), read), &reject);
            assert!(ended.is_ok(), "{fate:?} {at}: {ended:?}");
            assert!(failures.try_recv().is_err(), "{fate:?} {at}");
        }
        // The system says this of a peer that is gone, and of nothing else.
        hand::set(Instant::now());
        let slot = register(&EventSink::default());
        let driver = Driver::new(config.clone(), clock(), Some(&slot), Whose::default());
        let ended = driver.drive(&mut Called(slot, Some(fate), dead), &reject);
        assert!(ended.unwrap_err().error.raw_os_error().is_some());

        // What the client has sent is judged for itself, and no time is.
        for (failure, told) in [
            (HeadFailure::Parse(crate::PeerError::ObsFold), true),
            (HeadFailure::Timeout, false),
        ] {
            hand::set(Instant::now());
            let (tx, failures) = sync_channel(4);
            let events = EventSink::new(tx);
            let slot = register(&events);
            let driver = Driver::new(config.clone(), clock(), Some(&slot), Whose::default());
            slot.meet(fate);
            let mut stream = Called(slot, None, part);
            let ended = driver.head_error(&mut stream, &mut ServerConn::new(), failure);
            assert!(ended.is_ok(), "{fate:?}: {ended:?}");
            assert_eq!(failures.try_recv().is_ok(), told, "{fate:?}");
        }
    }
    // Without a call it is late, and that is told of the connection.
    hand::set(Instant::now());
    let slot = register(&EventSink::default());
    let driver = Driver::new(config.clone(), clock(), Some(&slot), Whose::default());
    let ended = driver.drive(&mut Called(slot, None, |_| Ok(0)), &reject);
    let over = crate::FailureCause::Cancelled(Cancelled::ConnectionDeadline);
    assert_eq!(ended.unwrap_err().cause, over);
}

#[test]
fn a_malformed_head_is_malformed_however_late_it_is_found() {
    use crate::exchange::{Exchange, Head};
    hand::set(Instant::now());
    let (mut exchange, mut conn) = Exchange::new(crate::ExchangeConfig::default(), &hand::clock());
    let _fed = conn.feed(b"GET / HTTP/1.1\r\n\r\n");
    hand::pass(Duration::from_secs(3600));
    let polled = exchange.poll(&mut conn).unwrap();
    assert!(matches!(polled, Head::Failed(HeadFailure::Parse(_))));
}

#[test]
fn listener_configuration_precedes_address_resolution() {
    struct Unreachable;
    impl std::net::ToSocketAddrs for Unreachable {
        type Iter = std::iter::Empty<std::net::SocketAddr>;
        fn to_socket_addrs(&self) -> io::Result<Self::Iter> {
            panic!("resolved before validating")
        }
    }
    for (monitor, persistent, retry, fault) in [
        (false, true, Duration::MAX, None),
        (true, false, Duration::from_nanos(1), None),
        (
            false,
            false,
            Duration::ZERO,
            Some(InvalidSetting::NoAcceptRetry),
        ),
        (
            true,
            true,
            Duration::MAX,
            Some(InvalidSetting::CancelWithKeepAlive),
        ),
    ] {
        let mut config = Config {
            cancel_on_disconnect: monitor,
            body_timeout: Duration::ZERO,
            ..Config::default()
        };
        config.exchange.keep_alive = persistent;
        config.admission.accept_retry = retry;
        config.transport.write_timeout = Duration::ZERO;
        config.transport.connection_timeout = Some(Duration::ZERO);
        config.exchange.head_timeouts.head = Duration::ZERO;
        config.admission.handshake_timeout = Duration::ZERO;
        let simple = config.validate_simple().err();
        assert_eq!(
            simple,
            monitor.then_some(InvalidSetting::CancelWithoutContext)
        );
        let Some(fault) = fault else {
            config.validate().unwrap();
            continue;
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for error in [
            config.validate().unwrap_err().into(),
            Server::bind(Unreachable, config.clone()).err().unwrap(),
            Server::from_listener(listener, config).err().unwrap(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(InvalidSetting::of(&error), Some(fault));
        }
    }
}
