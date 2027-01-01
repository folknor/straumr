use super::*;
use crate::exchange::HeadFailure;
use crate::{HeadErrors, UploadLimit};
use std::io::Read;
use straumr_base::time::Remaining;

mod caller_stop;
mod goodbye;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const EXPECT: &[u8] =
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n";

#[test]
fn a_shorter_wait_keeps_the_driver_and_cannot_be_extended() {
    let source = crate::clock::system();
    let end = Deadline::after(straumr_base::time::now(source.as_ref()), ms(10));
    let bounds = Bounds::new(&source, end, Remaining::For(ms(9)))
        .capped(Remaining::For(ms(3)))
        .capped(Remaining::For(ms(7)));
    assert_eq!(bounds.left(), Remaining::For(ms(3)));
    let (kept, limit) = bounds.driver().unwrap();
    assert!(straumr_base::Shared::ptr_eq(kept, &source));
    assert_eq!(limit, end);
}

fn manual_life() -> crate::life::Life {
    let cfg = crate::TransportConfig {
        clocks: hand::clocks(),
        ..Default::default()
    };
    crate::life::Life::own(&cfg, hand::now(), Whose::default(), Default::default())
}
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
    fn write_policy(&self) -> crate::blocking::WritePolicy {
        crate::blocking::WritePolicy::Whole
    }
    fn has_left(&self) -> bool {
        true
    }
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        left: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        let left = left.left();
        assert!(!buf.is_empty() && Remaining::For(wait) <= left);
        self.tick(0, wait)?;
        let cap = buf.len().min(self.read_size);
        self.input.read(&mut buf[..cap])
    }
    fn write_within(
        &mut self,
        data: &[u8],
        left: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        let left = left.left();
        self.tick(1, left.capped(straumr_base::time::MAX_WAIT))?;
        let n = data.len().min(self.write_size);
        self.output.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush_within(&mut self, left: crate::blocking::Bounds<'_>) -> io::Result<()> {
        let left = left.left();
        self.tick(2, left.capped(straumr_base::time::MAX_WAIT))
    }
    fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        hand::pass(self.finish_delay);
        self.finished = true;
        Ok(())
    }
}

type Answer =
    Decision<fn(Result<Vec<u8>, ReceiveError>, &Context<'_>) -> Result<Response, Cancelled>>;
fn driver(config: Config, start: straumr_base::time::Reading) -> Driver {
    Driver::standalone(
        config.transport.clocks.blocking().unwrap(),
        config,
        start,
        Whose::default(),
    )
}
fn reject(_: &RequestHead<'_>, _: &Context<'_>) -> Answer {
    Decision::Respond(Response::new(crate::FinalStatus::FORBIDDEN))
}

#[test]
fn partial_writes_and_flush_share_the_block_budget() {
    for (size, delay) in [(1, [ms(0), ms(3), ms(0)]), (999, [ms(0), ms(6), ms(5)])] {
        hand::reset();
        let mut stream = Script::new(GET);
        stream.write_size = size;
        stream.delay = delay;
        let config = Config {
            transport: crate::TransportConfig {
                write_timeout: straumr_base::time::Timeout::After(ms(10)),
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        let result = driver(config, clock()).drive(&mut stream, &reject);
        assert_eq!(result.unwrap_err().cause, crate::FailureCause::Timeout);
        if size == 1 {
            assert_eq!(stream.output, b"HTT");
            assert_eq!(&stream.attempts[1..], &[ms(10), ms(7), ms(4), ms(1)]);
        } else {
            assert!(stream.output.starts_with(b"HTTP/1.1 403 "));
            assert_eq!(&stream.attempts[1..], &[ms(10), ms(4)]);
        }
    }
}

/// A stream such as TLS sends each record whole. The peer takes a block in just the time that there
/// is for one, behind a head that is none, so that every record reaches into the next block.
#[test]
fn a_record_that_goes_whole_has_the_time_of_every_block_in_it() {
    struct Records(Script<'static>, Vec<usize>);
    impl Stream for Records {
        fn write_policy(&self) -> crate::blocking::WritePolicy {
            WritePolicy::Paced
        }
        fn has_left(&self) -> bool {
            true
        }
        fn read_within(
            &mut self,
            buf: &mut [u8],
            wait: Duration,
            l: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            self.0.read_within(buf, wait, l)
        }
        fn write_within(&mut self, _: &[u8], _: crate::blocking::Bounds<'_>) -> io::Result<usize> {
            panic!("it has a pace")
        }
        fn write_paced(
            &mut self,
            data: &[u8],
            _: Bounds<'_>,
            pace: &mut Paced,
        ) -> io::Result<usize> {
            let n = data.len().min(crate::BLOCK);
            for _ in 0..n {
                hand::pass(Duration::from_micros(1));
                pace.moved(1, clock());
                if pace.end().passed(clock()).unwrap() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
            self.1.push(n);
            Ok(n)
        }
        fn flush_within(&mut self, left: crate::blocking::Bounds<'_>) -> io::Result<()> {
            self.0.flush_within(left)
        }
        fn finish_writing(&mut self, left: crate::blocking::Bounds<'_>) -> io::Result<()> {
            self.0.finish_writing(left)
        }
    }
    let large = |_: &RequestHead<'_>, _: &Context<'_>| -> Answer {
        Decision::Respond(Response::new(crate::FinalStatus::OK).body(vec![7; 4 * crate::BLOCK]))
    };
    let block = crate::BLOCK as u64;
    // Whoever is slower than that is cut off.
    for (micros, enough) in [(block, true), (block - 2, false)] {
        hand::reset();
        let config = Config {
            transport: crate::TransportConfig {
                write_timeout: straumr_base::time::Timeout::After(Duration::from_micros(micros)),
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        let mut stream = Records(Script::new(GET), Vec::new());
        let served = driver(config, clock()).drive(&mut stream, &large);
        if enough {
            served.unwrap();
            assert_eq!(stream.1[1..], [crate::BLOCK; 4]);
        } else {
            assert_eq!(served.unwrap_err().cause, crate::FailureCause::Timeout);
        }
    }
}

/// One byte more than it was given, or than there was room for.
struct Boast {
    paces: bool,
    input: &'static [u8],
}
impl Stream for Boast {
    fn write_policy(&self) -> crate::blocking::WritePolicy {
        if self.paces {
            WritePolicy::Paced
        } else {
            WritePolicy::Whole
        }
    }
    fn has_left(&self) -> bool {
        true
    }
    fn read_within(
        &mut self,
        buf: &mut [u8],
        _: Duration,
        _: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        match self.input.read(buf)? {
            0 => Ok(buf.len() + 1),
            n => Ok(n),
        }
    }
    fn write_within(&mut self, data: &[u8], _: crate::blocking::Bounds<'_>) -> io::Result<usize> {
        Ok(data.len() + 1)
    }
    fn write_paced(&mut self, data: &[u8], _: Bounds<'_>, _: &mut Paced) -> io::Result<usize> {
        Ok(data.len() + 1)
    }
    fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_stream_that_says_too_much_ends_its_connection() {
    for paces in [false, true] {
        let mut stream = Boast { paces, input: GET };
        let config = Config::default();
        let start = straumr_base::time::Reading::system();
        let failed = driver(config, start)
            .drive(&mut stream, &reject)
            .unwrap_err();
        assert_eq!(failed.cause, crate::FailureCause::Transport);
        let error = failed.into_error();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let count = error.get_ref().unwrap();
        let count = count.downcast_ref::<straumr_base::BadCount>().unwrap();
        assert_eq!(count.transfer, straumr_base::Transfer::Write);
        assert_eq!(count.reported, count.offered + 1);
    }
}

/// Of input that nobody wants too, where it would count towards what may be discarded.
#[test]
fn a_read_that_says_too_much_is_no_discarded_input() {
    let (tx, events) = mpsc::sync_channel(4);
    let sink = EventSink::new(tx);
    let whose = Whose {
        events: sink.weak(),
        ..Whose::default()
    };
    let start = straumr_base::time::Reading::system();
    let driver = Driver::standalone(
        straumr_host::BlockingClock::system(),
        Config::default(),
        start,
        whose,
    );
    let mut stream = Boast {
        paces: false,
        input: b"",
    };
    driver.io.close(&mut stream, Goodbye::unread(true)).unwrap();
    let told: Vec<_> = events.try_iter().collect();
    let [crate::ListenerEvent::Failure { phase, cause, .. }] = &told[..] else {
        panic!("{told:?}");
    };
    let expected = (Phase::Linger, crate::FailureCause::Transport);
    assert_eq!((*phase, *cause), expected);
}

/// Drips share one budget, which the time before the connection is served
/// does not touch. That time counts against the connection's own.
#[test]
fn absolute_head_budget_includes_drips_and_starts_at_dispatch() {
    for (elapsed, total) in [
        (0, straumr_base::time::Timeout::Off),
        (10, straumr_base::time::Timeout::Off),
        (10, straumr_base::time::Timeout::After(ms(10))),
    ] {
        let start = clock();
        hand::set(start + ms(elapsed));
        let mut stream = Script::new(GET);
        stream.delay[0] = ms(3);
        stream.read_size = 1;
        let config = Config {
            exchange: crate::ExchangeConfig {
                head_timeouts: crate::HeadTimeouts {
                    head: straumr_base::time::Timeout::After(ms(10)),
                    idle: None,
                },
                ..Default::default()
            },
            transport: crate::TransportConfig {
                linger_timeout: straumr_base::time::Timeout::After(ms(0)),
                connection_timeout: total,
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        let result = driver(config, start).drive(&mut stream, &|_, _| -> Answer { panic!() });
        if total == straumr_base::time::Timeout::Off {
            result.unwrap();
            assert_eq!(stream.attempts[..4], [ms(10), ms(7), ms(4), ms(1)]);
            assert!(stream.output.starts_with(b"HTTP/1.1 408 "));
            assert!(stream.finished);
        } else {
            // It has asked for nothing, and that is no failure.
            result.unwrap();
            assert!(stream.attempts.is_empty() && stream.output.is_empty());
        }
    }
}

/// A connection that timed out by itself is over. Nothing is tried again on it
/// and nobody gets an answer, even when a budget ends at the same moment.
#[test]
fn a_transport_timeout_is_not_the_drivers() {
    struct Dead<'a>(&'a [u8], Duration);
    impl Stream for Dead<'_> {
        fn write_policy(&self) -> crate::blocking::WritePolicy {
            crate::blocking::WritePolicy::Whole
        }
        fn has_left(&self) -> bool {
            true
        }
        fn read_within(
            &mut self,
            buf: &mut [u8],
            _: Duration,
            _: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            if self.0.is_empty() {
                hand::pass(self.1);
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.0.read(buf)
        }
        fn write_within(&mut self, _: &[u8], _: crate::blocking::Bounds<'_>) -> io::Result<usize> {
            panic!("an answer on a dead connection")
        }
        fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            panic!("an answer on a dead connection")
        }
        fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            panic!("a goodbye on a dead connection")
        }
    }
    let upload = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\na";
    for input in [&b"GET /"[..], upload] {
        for late in [ms(0), ms(10)] {
            hand::reset();
            let config = Config {
                exchange: crate::ExchangeConfig {
                    head_timeouts: crate::HeadTimeouts {
                        head: straumr_base::time::Timeout::After(ms(10)),
                        idle: None,
                    },
                    ..Default::default()
                },
                transport: crate::TransportConfig {
                    clocks: clocks(),
                    ..Default::default()
                },
                body_timeout: straumr_base::time::Timeout::After(ms(10)),
                ..Config::default()
            };
            let error = driver(config, clock())
                .drive(&mut Dead(input, late), &|_, _| -> Answer {
                    Decision::ReadBody(|_, _| panic!("nobody waits for this"))
                })
                .unwrap_err();
            assert_eq!(error.error.kind(), io::ErrorKind::TimedOut);
            assert!(matches!(error.error, crate::time::Halt::Lost(_)));
        }
    }
}

/// The handler may still answer an upload the stream has lost, if the stream
/// takes the answer. It is not read from again to discard the rest.
#[test]
fn a_stream_that_failed_a_read_is_not_read_again() {
    struct Half<'a>(&'a [u8], bool, Vec<u8>);
    impl Stream for Half<'_> {
        fn write_policy(&self) -> crate::blocking::WritePolicy {
            crate::blocking::WritePolicy::Whole
        }
        fn has_left(&self) -> bool {
            true
        }
        fn read_within(
            &mut self,
            buf: &mut [u8],
            _: Duration,
            _: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            assert!(!self.1, "read again");
            if self.0.is_empty() {
                self.1 = true;
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.0.read(buf)
        }
        fn write_within(
            &mut self,
            data: &[u8],
            _: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            self.2.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            Ok(())
        }
    }
    let input = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\na";
    let mut stream = Half(input, false, Vec::new());
    driver(Config::default(), straumr_base::time::Reading::system())
        .drive(&mut stream, &|_, _| -> Answer {
            Decision::ReadBody(|body, _| {
                assert!(matches!(body, Err(ReceiveError::Io(_))));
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
    use crate::exchange::{Exchange, Head, UploadNeed, UploadPump, UploadStep};
    hand::reset();
    let mut conn = ServerConn::new();
    let head = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n";
    assert_eq!(conn.feed(head), head.len());
    assert!(matches!(conn.poll(), Ok(crate::ServerEvent::Request(_))));
    let mut pump = UploadPump::new(
        crate::exchange::UploadTime::new(Deadline::Never, &hand::clock()),
        straumr_base::time::Timeout::Off,
        straumr_base::time::Timeout::After(ms(10)),
    );
    #[cfg(feature = "web")]
    {
        let start = clock();
        hand::pass(ms(5));
        assert!(
            pump.received(crate::exchange::ReadOrigin::Waited(start), Ok(()))
                .is_ok()
        );
    }
    assert!(matches!(
        pump.poll(&mut conn, clock()),
        Ok(UploadStep::Need(UploadNeed::Read(
            Deadline::Never,
            UploadLimit::Total
        )))
    ));

    for (idle, first) in [
        (None, Deadline::after(clock(), ms(10))),
        (Some(straumr_base::time::Timeout::Off), Deadline::Never),
    ] {
        let config = crate::ExchangeConfig {
            head_timeouts: crate::HeadTimeouts {
                head: straumr_base::time::Timeout::After(ms(10)),
                idle,
            },
            keep_alive: true,
            ..Default::default()
        };
        let (mut exchange, mut conn) = Exchange::new(config, &manual_life());
        assert_eq!(conn.feed(GET), GET.len());
        assert!(matches!(exchange.poll(&mut conn), Ok(Head::Call(_))));
        let response = Response::new(crate::FinalStatus::NO_CONTENT);
        let mut out = Vec::new();
        conn.prepare_response(&response)
            .unwrap()
            .commit(None, &mut out);
        assert_eq!(
            exchange.finish(&conn, false, crate::exchange::NextInput::Idle),
            None
        );
        while let Ok(Head::Again) = exchange.poll(&mut conn) {}
        let Ok(Head::Read(end)) = exchange.poll(&mut conn) else {
            panic!("the next head")
        };
        assert_eq!(end.0, first);
        assert_eq!(
            end.1,
            if idle.is_some() {
                Budget::Idle
            } else {
                Budget::Head
            }
        );
        assert_eq!(conn.feed(b"G"), 1);
        let Ok(Head::Read(end)) = exchange.poll(&mut conn) else {
            panic!("the next head")
        };
        assert_eq!(end.0, Deadline::after(clock(), ms(10)));
        assert_eq!(end.1, Budget::Head);
    }
}

/// The engine may not have room for it before it is polled.
#[test]
fn a_request_that_a_driver_still_holds_has_the_time_of_a_head() {
    use crate::exchange::{Exchange, Head};
    hand::reset();
    let config = crate::ExchangeConfig {
        head_timeouts: crate::HeadTimeouts {
            head: straumr_base::time::Timeout::After(ms(10)),
            idle: Some(straumr_base::time::Timeout::After(Duration::ZERO)),
        },
        keep_alive: true,
        ..Default::default()
    };
    for begun in [true, false] {
        let (mut exchange, mut conn) = Exchange::new(config, &manual_life());
        assert_eq!(conn.feed(GET), GET.len());
        assert!(matches!(exchange.poll(&mut conn), Ok(Head::Call(_))));
        let response = Response::new(crate::FinalStatus::NO_CONTENT);
        conn.respond(&response, &mut Vec::new()).unwrap();
        assert_eq!(exchange.finish(&conn, false, begun.into()), None);
        let expired = matches!(exchange.poll(&mut conn), Ok(Head::Close));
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
        hand::reset();
        let config = crate::ExchangeConfig {
            head_timeouts: crate::HeadTimeouts {
                head: straumr_base::time::Timeout::After(ms(10)),
                idle: idle.map(Into::into),
            },
            keep_alive: true,
            ..Default::default()
        };
        let (mut exchange, mut conn) = Exchange::new(config, &manual_life());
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
        assert_eq!(
            exchange.finish(&conn, false, crate::exchange::NextInput::Idle),
            None
        );
        // The time until it is polled again is the peer's as well.
        hand::set(end + ms(1));
        let mut read = |more: &[u8]| {
            assert_eq!(conn.feed(more), more.len());
            loop {
                match exchange.poll(&mut conn) {
                    Ok(Head::Again) => {}
                    Ok(Head::Read(deadline)) => {
                        return (deadline.0, exchange.idle_since(&conn));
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
        hand::reset();
        let mut stream = Script::new(EXPECT);
        stream.delay = [ms(5), ms(4), ms(3)];
        if slow {
            stream.write_size = 1;
        }
        let config = Config {
            transport: crate::TransportConfig {
                linger_timeout: straumr_base::time::Timeout::After(ms(0)),
                clocks: clocks(),
                ..Default::default()
            },
            body_timeout: straumr_base::time::Timeout::After(ms(10)),
            ..Config::default()
        };
        let result = driver(config, clock()).drive(&mut stream, &|_, _| -> Answer {
            Decision::ReadBody(|body, _| {
                assert!(matches!(
                    body,
                    Err(ReceiveError::Timeout(UploadLimit::Total))
                ));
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
        hand::reset();
        let mut stream = Script::new(EXPECT);
        stream.delay[0] = ms(6);
        let config = Config {
            transport: crate::TransportConfig {
                connection_timeout: straumr_base::time::Timeout::After(ms(10)),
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
        hand::reset();
        let mut stream = Script::new(&input);
        stream.read_size = head.len();
        stream.delay[0] = ms(1);
        let config = Config {
            transport: crate::TransportConfig {
                linger_timeout: straumr_base::time::Timeout::After(ms(time)),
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
            config.exchange.head_timeouts.head =
                straumr_base::time::Timeout::After(Duration::from_secs(1));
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
        hand::reset();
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
                    assert!(matches!(body, Err(ReceiveError::TooLarge)));
                    Ok(Response::new(crate::FinalStatus::CONTENT_TOO_LARGE))
                })
            })
            .unwrap();
        assert!(stream.output.starts_with(b"HTTP/1.1 413 "));
    }
    for input in [&b"GET / HTTP/1.1\r\n\r\n"[..], b"GET /"] {
        hand::reset();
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
        hand::reset();
        let mut stream = Script::new(input);
        stream.read_size = 1;
        stream.delay[0] = ms(1);
        let config = Config {
            exchange: crate::ExchangeConfig {
                head_timeouts: crate::HeadTimeouts {
                    head: if input.len() == 5 {
                        straumr_base::time::Timeout::After(ms(3))
                    } else {
                        straumr_base::time::Timeout::After(ms(100))
                    },
                    idle: None,
                },
                limits: crate::Limits::new()
                    .try_with_max_start_line(straumr_http_core::ByteCount(16))
                    .unwrap()
                    .try_with_max_header_bytes(straumr_http_core::ByteCount(2))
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

#[test]
fn an_incomplete_request_never_reads_past_eof() {
    for input in [
        b"GET / HTTP/1.1\r\n".as_slice(),
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\na",
    ] {
        let mut stream = Script::new(input);
        driver(Config::default(), straumr_base::time::Reading::system())
            .drive(&mut stream, &|_, _| -> Answer {
                Decision::ReadBody(|body, _| {
                    assert!(matches!(
                        body,
                        Err(ReceiveError::Peer(crate::HttpRule::UnexpectedEof))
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
    for total in [
        straumr_base::time::Timeout::Off,
        straumr_base::time::Timeout::After(ms(5)),
    ] {
        let mut stream = Script::new(GET);
        stream.finish_delay = ms(5);
        let config = Config {
            transport: crate::TransportConfig {
                clocks: clocks(),
                connection_timeout: total,
                write_timeout: straumr_base::time::Timeout::After(ms(5)),
                linger_timeout: straumr_base::time::Timeout::After(Duration::ZERO),
                ..Default::default()
            },
            ..Config::default()
        };
        let driver = driver(config, clock());
        let failed = driver.drive(&mut stream, &reject).unwrap_err();
        assert!(stream.finished);
        if total != straumr_base::time::Timeout::Off {
            // The operation is the half-close. The failure pins the overriding deadline.
            assert_eq!(driver.io.current(), Phase::Linger);
            assert_eq!(failed.phase, Some(Phase::Connection));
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

#[test]
fn a_zero_write_budget_never_counts_as_a_disconnect() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let socket = listener.accept().unwrap().0;
    socket.set_nonblocking(true).unwrap();
    let config = Config {
        transport: crate::TransportConfig {
            write_timeout: straumr_base::time::Timeout::After(Duration::ZERO),
            ..Default::default()
        },
        ..Config::default()
    };
    let mut driver = driver(config, straumr_base::time::Reading::system());
    driver.monitoring = Monitoring::Disconnect(Disconnect::default());
    let socket = endpoint::Endpoint::Tcp(std::sync::Arc::new(socket));
    let transport = Some(Transport::Plain(outlet::Plain::new(socket)));
    Context::new(&driver, transport.as_ref(), true)
        .check()
        .unwrap();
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
        fn write_policy(&self) -> crate::blocking::WritePolicy {
            crate::blocking::WritePolicy::Whole
        }
        fn has_left(&self) -> bool {
            true
        }
        fn read_within(
            &mut self,
            buf: &mut [u8],
            _: Duration,
            _: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            if let Some(fate) = self.1.take() {
                self.0.meet(fate);
            }
            hand::pass(Duration::from_secs(3600));
            (self.2)(buf)
        }
        fn write_within(&mut self, _: &[u8], _: crate::blocking::Bounds<'_>) -> io::Result<usize> {
            panic!("nobody is to be answered");
        }
        fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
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
            connection_timeout: straumr_base::time::Timeout::After(Duration::from_secs(60)),
            clocks: clocks(),
            ..Default::default()
        },
        ..Config::default()
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let register = |events: &EventSink| {
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = Arc::new(listener.accept().unwrap().0);
        let inbound = source::Inbound::Plain(endpoint::Endpoint::Tcp(socket));
        let mut slot = Slot::register(
            &inbound,
            crate::blocking::listener::Registration::Head,
            hand::clock(),
        );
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
            hand::reset();
            let (tx, failures) = sync_channel(4);
            let events = EventSink::new(tx);
            let slot = register(&events);
            let driver = Driver::attached(config.clone(), clock(), &slot);
            let ended = driver.drive(&mut Called(slot, Some(fate), read), &reject);
            assert!(ended.is_ok(), "{fate:?} {at}: {ended:?}");
            assert!(failures.try_recv().is_err(), "{fate:?} {at}");
        }
        // The system says this of a peer that is gone, and of nothing else.
        hand::reset();
        let slot = register(&EventSink::default());
        let driver = Driver::attached(config.clone(), clock(), &slot);
        let ended = driver.drive(&mut Called(slot, Some(fate), dead), &reject);
        assert!(ended.unwrap_err().into_error().raw_os_error().is_some());

        // What the client has sent is judged for itself, and no time is.
        for (failure, told) in [
            (HeadFailure::Parse(crate::HttpRule::ObsFold), true),
            (HeadFailure::Stalled, false),
        ] {
            hand::reset();
            let (tx, failures) = sync_channel(4);
            let events = EventSink::new(tx);
            let slot = register(&events);
            let driver = Driver::attached(config.clone(), clock(), &slot);
            slot.meet(fate);
            let mut stream = Called(slot, None, part);
            assert!(matches!(
                Exchange::claim::<()>(driver.io.life(), Err(failure)),
                Ok(crate::exchange::Turn::Close)
            ));
            let ended = driver.close(&mut stream, Goodbye::default());
            assert!(ended.is_ok(), "{fate:?}: {ended:?}");
            assert_eq!(failures.try_recv().is_ok(), told, "{fate:?}");
        }
    }
    // Nor has one that is late without a call. Nobody looks at what comes when the time is up.
    let silent: Read = |_| Err(io::ErrorKind::WouldBlock.into());
    for read in [silent, part, |_| Ok(0)] {
        hand::reset();
        let slot = register(&EventSink::default());
        let driver = Driver::attached(config.clone(), clock(), &slot);
        let ended = driver.drive(&mut Called(slot, None, read), &reject);
        assert!(ended.is_ok(), "{ended:?}");
    }
}

/// Whoever answers, a connection that is idle when its time is up ends in the ordinary way, also if it
/// has never been anything else.
#[test]
fn a_connection_that_expires_while_nothing_is_asked_has_not_failed() {
    let half = [GET, b"GET / HT"].concat();
    for (input, begun) in [
        (&b""[..], false),
        (b"\r\n", false),
        (b"GET / HT", true),
        (GET, false),
        (&half, true),
    ] {
        /// Whoever has said all that it says stays silent until the time is up.
        struct Silent<'a>(&'a [u8]);
        impl Stream for Silent<'_> {
            fn write_policy(&self) -> crate::blocking::WritePolicy {
                crate::blocking::WritePolicy::Whole
            }
            fn has_left(&self) -> bool {
                true
            }
            fn read_within(
                &mut self,
                buf: &mut [u8],
                wait: Duration,
                _: crate::blocking::Bounds<'_>,
            ) -> io::Result<usize> {
                if self.0.is_empty() {
                    hand::pass(wait);
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                self.0.read(buf)
            }
            fn write_within(
                &mut self,
                data: &[u8],
                _: crate::blocking::Bounds<'_>,
            ) -> io::Result<usize> {
                Ok(data.len())
            }
            fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
                Ok(())
            }
            fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
                Ok(())
            }
        }
        let transport = crate::TransportConfig {
            connection_timeout: straumr_base::time::Timeout::After(ms(10)),
            clocks: clocks(),
            ..Default::default()
        };
        let over = crate::FailureCause::Cancelled(Cancelled::ConnectionDeadline);
        hand::reset();
        let mut config = Config {
            transport: transport.clone(),
            ..Config::default()
        };
        config.exchange.keep_alive = true;
        let ended = driver(config, clock()).drive(&mut Silent(input), &|_, _| -> Answer {
            Decision::Respond(Response::new(crate::FinalStatus::NO_CONTENT))
        });
        let cause = ended.err().map(|e| e.cause);
        assert_eq!(cause, begun.then_some(over), "{input:?}");
        #[cfg(feature = "web")]
        {
            hand::reset();
            let config = crate::web::Config {
                transport,
                ..Default::default()
            };
            let app = crate::web::App::default();
            let (info, resources) = Default::default();
            let ended = crate::web::serve_connection(Silent(input), &app, config, info, resources);
            let cause = ended.err().map(|e| e.cause);
            assert_eq!(cause, begun.then_some(over), "{input:?}");
        }
    }
}

#[test]
fn a_malformed_head_is_malformed_however_late_it_is_found() {
    use crate::exchange::{Exchange, Head};
    hand::reset();
    let (mut exchange, mut conn) = Exchange::new(crate::ExchangeConfig::default(), &manual_life());
    let _fed = conn.feed(b"GET / HTTP/1.1\r\n\r\n");
    hand::pass(Duration::from_secs(3600));
    let polled = exchange.poll(&mut conn).unwrap();
    assert!(matches!(polled, Head::Failed(HeadFailure::Parse(_))));
}

#[test]
fn only_a_single_exchange_can_monitor_disconnects() {
    for (monitor, persistent, retry, fault) in [
        (false, true, Duration::MAX, None),
        (true, false, Duration::from_nanos(1), None),
        (
            true,
            true,
            Duration::MAX,
            Some(InvalidSetting::CancelWithKeepAlive),
        ),
    ] {
        let mut config = Config {
            body_timeout: straumr_base::time::Timeout::After(Duration::ZERO),
            ..Config::default()
        };
        config.exchange.keep_alive = persistent;
        config.admission.accept_retry = crate::NonZeroDuration::new(retry).unwrap();
        config.transport.write_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
        config.transport.connection_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
        config.exchange.head_timeouts.head = straumr_base::time::Timeout::After(Duration::ZERO);
        config.admission.handshake_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
        config.validate().unwrap();
        let monitoring = if monitor {
            Monitoring::Disconnect(Disconnect::default())
        } else {
            Monitoring::Off
        };
        assert_eq!(config.validate_context(monitoring).err(), fault);
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn invalid_clock_precedes_address_resolution() {
    struct Unreachable;
    impl std::net::ToSocketAddrs for Unreachable {
        type Iter = std::iter::Empty<std::net::SocketAddr>;
        fn to_socket_addrs(&self) -> io::Result<Self::Iter> {
            panic!("resolved before validating")
        }
    }
    let mut config = Config::default();
    config.transport.clocks.monotonic = Some(straumr_base::Shared::new(std::sync::Arc::new(
        straumr_host::TokioClock::try_current().unwrap(),
    )));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    for error in [
        config.validate().unwrap_err().into(),
        Server::bind(Unreachable, config.clone()).err().unwrap(),
        Server::from_listener(listener, config).err().unwrap(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            InvalidSetting::of(&error),
            Some(InvalidSetting::BlockingClock)
        );
    }
}

#[test]
fn expiry_during_decoding_only_overrides_success() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    for (chunk, malformed) in [
        (&b"z\r\n"[..], true),
        (b"1\r\na\r\n", false),
        (b"0\r\n\r\n", false),
    ] {
        let mut conn = ServerConn::new();
        let head = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(conn.feed(head), head.len());
        assert!(matches!(conn.poll(), Ok(crate::ServerEvent::Request(_))));
        assert_eq!(conn.feed(chunk), chunk.len());

        // The connection check and the start of the poll are in time.
        // The first sample after the poll is late.
        let calls = AtomicUsize::new(0);
        let clock = straumr_test_host::SkewedClock::new(move || {
            if calls.fetch_add(1, Ordering::Relaxed) < 2 {
                Duration::ZERO
            } else {
                Duration::from_secs(7200)
            }
        });
        let mut config = Config::default();
        config.transport.clocks.monotonic = Some(clock.handle());
        config.transport.connection_timeout = straumr_base::time::Timeout::Off;
        let start = straumr_base::time::Clock::base(&*clock).reading(std::time::Instant::now());
        let body = driver(config, start)
            .collect(
                &mut Script::new(&[]),
                &mut conn,
                Deadline::after(start, Duration::from_secs(3600)),
                BodyBudget::collection(BodyLimit(10)),
            )
            .unwrap();
        if malformed {
            assert!(matches!(body, Err(ReceiveError::Peer(_))));
        } else {
            assert!(matches!(
                body,
                Err(ReceiveError::Timeout(UploadLimit::Total))
            ));
        }
    }
}

#[cfg(feature = "web")]
#[test]
fn one_reply_can_pause_without_changing_the_next_reply() {
    use crate::web::{App, Reply, serve_connection};
    use crate::{BodyLimit, FinalStatus, Method};
    use straumr_base::time::Timeout;
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/pause",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Reply::from(Response::new(FinalStatus::OK).body(b"media".to_vec()))
                .write_timeout(Timeout::Off)
        }),
    );
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async { Response::new(FinalStatus::OK) }),
    );
    let first = b"GET /pause HTTP/1.1\r\nHost: a\r\n\r\n";
    for next in [false, true] {
        hand::reset();
        let mut config = crate::web::Config::default();
        config.transport.clocks = clocks();
        config.transport.write_timeout = Timeout::After(ms(5));
        let input = [first.as_slice(), if next { GET } else { &[] }].concat();
        let mut stream = Script::new(&input);
        stream.delay[1] = ms(9);
        let start = clock();
        let served = serve_connection(stream, &app, config, Default::default(), Default::default());
        assert!((clock() - start).unwrap() >= ms(9));
        if next {
            assert_eq!(served.err().unwrap().error.kind(), io::ErrorKind::TimedOut);
        } else {
            assert!(served.unwrap().is_none());
        }
    }
}

#[test]
fn only_what_the_connection_said_is_a_failure_of_the_upload() {
    use crate::UploadLimit;
    let cut = cut_off;
    let own = cut(Failed::internal(io::Error::other("no space"))).unwrap_err();
    assert_eq!(own.cause, crate::FailureCause::Internal);
    let gone = cut(Failed::wire(io::ErrorKind::ConnectionReset.into())).unwrap_err();
    assert_eq!(gone.cause, crate::FailureCause::Transport);
    let late = cut(Failed::from(crate::time::Halt::Budget(Budget::Body(
        UploadLimit::Total,
    ))));
    assert!(matches!(
        late,
        Ok(ReceiveError::Timeout(UploadLimit::Total))
    ));
    let other = cut(Failed::wire(io::Error::other("the stream's own")));
    assert!(matches!(other, Ok(ReceiveError::Io(_))));
}
