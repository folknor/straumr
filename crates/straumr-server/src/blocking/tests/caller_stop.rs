use super::*;

/// A stream of the caller's whose every call can do anything.
struct Own<'a> {
    read: &'a dyn Fn(&mut [u8], Duration) -> io::Result<usize>,
    finish: &'a dyn Fn() -> io::Result<()>,
    output: &'a std::cell::RefCell<Vec<u8>>,
}
impl Stream for Own<'_> {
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
        (self.read)(buf, wait)
    }
    fn write_within(&mut self, data: &[u8], _: crate::blocking::Bounds<'_>) -> io::Result<usize> {
        self.output.borrow_mut().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        (self.finish)()
    }
}
#[cfg(feature = "web")]
fn serve_own(
    app: &crate::web::App,
    stop: crate::StopToken,
    stream: Own<'_>,
) -> (Option<ConnectionError>, Vec<crate::ListenerEvent>) {
    let mut config = crate::web::Config::default();
    config.transport.clocks = clocks();
    config.transport.connection_timeout =
        straumr_base::time::Timeout::After(Duration::from_secs(1000));
    let info = crate::web::ContextInfo {
        stop,
        ..Default::default()
    };
    let (tx, events) = mpsc::sync_channel(4);
    let sink = EventSink::new(tx);
    let served = crate::web::serve_connection(stream, app, config, info, sink.into());
    (served.err(), events.try_iter().collect())
}

/// The stop comes with a read. What a stream says itself is told all the same, and no time
/// that is up at the same moment.
#[cfg(feature = "web")]
#[test]
fn a_stop_of_the_callers_ends_a_connection_that_waits_for_a_head() {
    use crate::{FailureCause, StopSource};
    type Read = fn(&mut [u8]) -> io::Result<usize>;
    let nothing: Read = |_| Err(io::ErrorKind::WouldBlock.into());
    let all: Read = |buf| {
        buf[..GET.len()].copy_from_slice(GET);
        Ok(GET.len())
    };
    let half: Read = |buf| {
        buf[..9].copy_from_slice(&GET[..9]);
        Ok(9)
    };
    let fails: Read = |_| Err(io::Error::other("the stream's own"));
    let app = crate::web::App::default();
    for (read, failed) in [(nothing, false), (all, false), (half, false), (fails, true)] {
        // In time, too late for a head, and too late for the connection.
        for late in [0, 100, 2000] {
            hand::reset();
            let (source, output) = (StopSource::new(), Default::default());
            let reads = Cell::new(0);
            let stream = Own {
                read: &|buf, _| {
                    assert_eq!(reads.replace(reads.get() + 1), 0, "it reads on");
                    hand::pass(Duration::from_secs(late));
                    source.stop();
                    read(buf)
                },
                finish: &|| Ok(()),
                output: &output,
            };
            let (ended, told) = serve_own(&app, source.token(), stream);
            assert!(output.borrow().is_empty(), "{late}");
            assert!(told.is_empty(), "{late} {told:?}");
            // As without a stop: the end of the connection's time may have caused it, and that
            // is no failure before a head has begun.
            let expected = (failed && late != 2000).then_some(FailureCause::Transport);
            assert_eq!(ended.map(|ended| ended.cause), expected, "{late}");
        }
    }
    // One from before the first read, which nothing is read after.
    let (source, output) = (StopSource::new(), Default::default());
    source.stop();
    let stream = Own {
        read: &|_, _| unreachable!("it was stopped"),
        finish: &|| Ok(()),
        output: &output,
    };
    let (ended, told) = serve_own(&app, source.token(), stream);
    assert!(ended.is_none() && told.is_empty() && output.borrow().is_empty());
}

/// The request that it has goes on, and no other follows. An end that goes wrong is excused,
/// unless the reply needs it.
#[cfg(feature = "web")]
#[test]
fn a_stop_of_the_callers_lets_a_request_finish() {
    use crate::{StopSource, web::Reply};
    for (request, in_goodbye) in [
        (GET, false),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
            true,
        ),
        (b"GET / HTTP/1.0\r\n\r\n", false),
    ] {
        let source = StopSource::new();
        let mut app = crate::web::App::default();
        let stops = source.clone();
        app.routes.add(
            crate::Method::GET,
            "/",
            crate::BodyLimit(0),
            crate::web::Handler::future(move |_| {
                if !in_goodbye {
                    stops.stop();
                }
                async { Reply::reader(crate::FinalStatus::OK, None, &b"whole"[..]) }
            }),
        );
        hand::reset();
        let (reads, output) = (Cell::new(0), Default::default());
        let stream = Own {
            read: &|buf, _| {
                assert_eq!(reads.replace(reads.get() + 1), 0, "it reads on");
                buf[..request.len()].copy_from_slice(request);
                Ok(request.len())
            },
            finish: &|| {
                source.stop();
                Err(io::ErrorKind::PermissionDenied.into())
            },
            output: &output,
        };
        let (ended, told) = serve_own(&app, source.token(), stream);
        let output = String::from_utf8(output.take()).unwrap();
        assert!(output.contains("whole"), "{output}");
        assert!(output.contains("connection: close"), "{output}");
        assert!(told.is_empty(), "{told:?}");
        let expected = request.ends_with(b"1.0\r\n\r\n").then_some(Phase::Response);
        assert_eq!(ended.map(|ended| ended.phase), expected);
    }
}

/// There is something to look for only while somebody can stop it, also if the wait began before.
#[cfg(feature = "web")]
#[test]
fn a_connection_that_nobody_can_stop_waits_in_one_go() {
    let gone = crate::StopSource::new().token();
    let slice = crate::TransportConfig::default().read_slice.get();
    let source = crate::StopSource::new();
    let token = source.token();
    let source = Cell::new(Some(source));
    let whole = straumr_base::time::MAX_WAIT;
    for (stop, expected) in [
        (gone, [whole; 2]),
        (crate::StopToken::default(), [whole; 2]),
        (token, [slice, whole]),
    ] {
        let last = expected[0] == slice;
        let waited = std::cell::RefCell::new(Vec::new());
        let output = Default::default();
        let stream = Own {
            read: &|_, wait| {
                waited.borrow_mut().push(wait);
                if waited.borrow().len() == 2 {
                    return Ok(0);
                }
                if last {
                    drop(source.take());
                }
                Err(io::ErrorKind::WouldBlock.into())
            },
            finish: &|| Ok(()),
            output: &output,
        };
        let mut config = crate::web::Config::default();
        config.exchange.head_timeouts.head = straumr_base::time::Timeout::Off;
        let info = crate::web::ContextInfo {
            stop,
            ..Default::default()
        };
        let app = crate::web::App::default();
        let served = crate::web::serve_connection(stream, &app, config, info, Default::default());
        assert!(served.is_ok());
        assert_eq!(*waited.borrow(), expected);
    }
}

/// A stop can come before the first read, with the head, or once the
/// callback owns the request. Only the last case owes a final reply.
#[test]
fn a_callback_stops_at_the_claim_even_with_a_pipeline() {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum At {
        Before,
        Read,
        Claimed,
    }
    for at in [At::Before, At::Read, At::Claimed] {
        let source = crate::StopSource::new();
        let output = Default::default();
        let (reads, calls, ends) = (Cell::new(0), Cell::new(0), Cell::new(0));
        let input = [EXPECT, b"abc", GET].concat();
        let stream = Own {
            read: &|buf, _| {
                assert_eq!(reads.replace(reads.get() + 1), 0);
                if at == At::Read {
                    source.stop();
                }
                buf[..input.len()].copy_from_slice(&input);
                Ok(input.len())
            },
            finish: &|| {
                ends.set(ends.get() + 1);
                Ok(())
            },
            output: &output,
        };
        if at == At::Before {
            source.stop();
        }
        let mut cfg = Config {
            stop: source.token(),
            ..Default::default()
        };
        cfg.transport.linger_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
        let (tx, events) = mpsc::sync_channel(4);
        serve_connection(
            stream,
            cfg,
            ConnectionInfo::default(),
            EventSink::new(tx),
            |_| {
                calls.set(calls.get() + 1);
                source.stop();
                Decision::ReadBody(|body: Collected| {
                    assert_eq!(body.unwrap(), b"abc");
                    Response::new(crate::FinalStatus::NO_CONTENT)
                })
            },
        )
        .unwrap();
        assert_eq!(reads.get(), i32::from(at != At::Before));
        assert_eq!(calls.get(), i32::from(at == At::Claimed));
        assert_eq!(ends.get(), 1);
        assert!(events.try_recv().is_err());
        let sent = String::from_utf8(output.take()).unwrap();
        if at == At::Claimed {
            assert!(
                sent.contains("HTTP/1.1 204 ") && sent.contains("connection: close"),
                "{sent}"
            );
        } else {
            assert!(sent.is_empty(), "{at:?} {sent}");
        }
    }
}
