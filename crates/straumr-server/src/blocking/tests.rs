use super::*;
use crate::HeadErrors;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const EXPECT: &[u8] =
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

// The script advances the same monotonic source the driver receives in Config.
thread_local! {
    static CLOCK: Cell<Instant> = Cell::new(Instant::now());
}

fn clock() -> Instant {
    CLOCK.get()
}

fn clocks() -> crate::Clocks {
    crate::Clocks {
        monotonic: clock,
        ..Default::default()
    }
}

struct Script<'a> {
    input: &'a [u8],
    output: Vec<u8>,
    delay: [Duration; 3],
    budget: Duration,
    read_size: usize,
    write_size: usize,
    finished: bool,
    attempts: Vec<Duration>,
}

impl<'a> Script<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            output: Vec::new(),
            delay: [Duration::ZERO; 3],
            budget: Duration::ZERO,
            read_size: usize::MAX,
            write_size: usize::MAX,
            finished: false,
            attempts: Vec::new(),
        }
    }

    fn tick(&mut self, op: usize) -> io::Result<()> {
        self.attempts.push(self.budget);
        CLOCK.set(clock() + self.delay[op].min(self.budget));
        if self.delay[op] > self.budget {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }
}

impl Read for Script<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(!buf.is_empty());
        self.tick(0)?;
        let cap = buf.len().min(self.read_size);
        self.input.read(&mut buf[..cap])
    }
}

impl Write for Script<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.tick(1)?;
        let n = data.len().min(self.write_size);
        self.output.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tick(2)
    }
}

impl Stream for Script<'_> {
    fn read_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.budget = d;
        Ok(())
    }
    fn write_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.budget = d;
        Ok(())
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        self.finished = true;
        Ok(())
    }
}

type Answer = Decision<fn(Result<Vec<u8>, BodyError>, &Context<'_>) -> Result<Response, Cancelled>>;
fn reject(_: &RequestHead<'_>, _: &Context<'_>) -> Answer {
    Decision::Respond(Response::new(crate::FinalStatus::FORBIDDEN))
}

#[test]
fn partial_output_and_flush_share_one_deadline() {
    for (size, delay) in [(1, [ms(0), ms(3), ms(0)]), (999, [ms(0), ms(6), ms(5)])] {
        CLOCK.set(Instant::now());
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
        let result = Driver::new(config, clock(), None).drive(&mut stream, &reject);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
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
        CLOCK.set(start + ms(elapsed));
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
        let result =
            Driver::new(config, start, None).drive(&mut stream, &|_, _| -> Answer { panic!() });
        if total.is_none() {
            result.unwrap();
            assert_eq!(stream.attempts[..4], [ms(10), ms(7), ms(4), ms(1)]);
            assert!(stream.output.starts_with(b"HTTP/1.1 408 "));
            assert!(stream.finished);
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(stream.attempts.is_empty());
        }
    }
}

#[test]
fn interim_uses_body_budget_and_failed_interim_never_starts_final() {
    for slow in [false, true] {
        CLOCK.set(Instant::now());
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
        let result = Driver::new(config, clock(), None).drive(&mut stream, &|_, _| -> Answer {
            Decision::ReadBody(|body, _| {
                assert!(matches!(body, Err(BodyError::Timeout)));
                Ok(Response::new(crate::FinalStatus::REQUEST_TIMEOUT))
            })
        });
        if slow {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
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
        CLOCK.set(Instant::now());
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
        let result = Driver::new(config, clock(), None).drive(&mut stream, &|_, _| -> Answer {
            if !during_body {
                CLOCK.set(clock() + ms(5));
            }
            Decision::ReadBody(|_, _| panic!("late completion"))
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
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
        CLOCK.set(Instant::now());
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
        Driver::new(config, clock(), None)
            .drive(&mut stream, &reject)
            .unwrap();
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
        CLOCK.set(Instant::now());
        let mut stream = Script::new(input);
        let config = Config {
            transport: crate::TransportConfig {
                clocks: clocks(),
                ..Default::default()
            },
            collection_limit: BodyLimit(2),
            ..Config::default()
        };
        Driver::new(config, clock(), None)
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
        CLOCK.set(Instant::now());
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
        Driver::new(config, clock(), None)
            .drive(&mut stream, &reject)
            .unwrap();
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
        CLOCK.set(Instant::now());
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
        Driver::new(config, clock(), None)
            .drive(&mut stream, &reject)
            .unwrap();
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
    let mut wire = transport::Socket::new(stream, &cfg, &Default::default());
    let request_budget = Deadline::new(clock(), ms(100));
    assert_eq!(block_on(wire.read(&mut [0], request_budget)).unwrap(), 1);
    let error = block_on(wire.read(&mut [0], request_budget)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
