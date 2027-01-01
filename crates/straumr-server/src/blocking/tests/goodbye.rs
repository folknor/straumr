use super::*;

/// A client that asks for something and whose end the test decides on.
struct Leaver<'a> {
    input: &'a [u8],
    /// What a read says once that is used up, or the end.
    then: Option<io::ErrorKind>,
    /// Gets the time there is for it.
    finish: &'a dyn Fn(Duration) -> io::Result<()>,
}
impl Stream for Leaver<'_> {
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
        left: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        let left = left.left();
        match self.then {
            Some(kind) if self.input.is_empty() => {
                if kind == io::ErrorKind::WouldBlock {
                    hand::pass(left.capped(straumr_base::time::MAX_WAIT));
                }
                Err(kind.into())
            }
            _ => self.input.read(buf),
        }
    }
    fn write_within(&mut self, data: &[u8], _: crate::blocking::Bounds<'_>) -> io::Result<usize> {
        Ok(data.len())
    }
    fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, left: crate::blocking::Bounds<'_>) -> io::Result<()> {
        let left = left.left();
        (self.finish)(left.capped(straumr_base::time::MAX_WAIT))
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
    let late = || straumr_host::stream::over(io::ErrorKind::TimedOut.into());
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
    struct Later(
        std::sync::atomic::AtomicUsize,
        std::sync::Arc<straumr_test_support::HandClock>,
    );
    // own clock: it moves the one of the thread, which the stream here waits on.
    impl Clock for Later {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.1.base()
        }
        fn now(&self) -> Instant {
            let asked = &self.0;
            if asked.load(std::sync::atomic::Ordering::Relaxed) > 0
                && asked.fetch_sub(1, std::sync::atomic::Ordering::Relaxed) == 1
            {
                // This one is still in time.
                let now = self.1.now();
                self.1.advance(ms(1000));
                return now;
            }
            self.1.now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
            Box::pin(std::future::pending())
        }
    }
    struct Reads(std::sync::Arc<Later>, fn() -> io::Error);
    impl Stream for Reads {
        fn write_policy(&self) -> crate::blocking::WritePolicy {
            crate::blocking::WritePolicy::Whole
        }
        fn has_left(&self) -> bool {
            true
        }
        fn read_within(
            &mut self,
            _: &mut [u8],
            _: Duration,
            _: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            self.0.0.store(1, std::sync::atomic::Ordering::Relaxed);
            Err((self.1)())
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
    let gone: fn() -> io::Error = || io::ErrorKind::ConnectionReset.into();
    let other: fn() -> io::Error = || Cancelled::ConnectionDeadline.into();
    for (error, total, told) in [
        (gone, straumr_base::time::Timeout::After(ms(500)), 0),
        (other, straumr_base::time::Timeout::Off, 1),
    ] {
        hand::reset();
        let clock = std::sync::Arc::new(Later(0.into(), hand::source()));
        let config = Config {
            transport: crate::TransportConfig {
                connection_timeout: total,
                clocks: crate::Clocks {
                    monotonic: Some(straumr_base::Shared::new(std::sync::Arc::<Later>::clone(
                        &clock,
                    ))),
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
        let driver = Driver::standalone(
            config.transport.clocks.blocking().unwrap(),
            config,
            hand::now(),
            whose,
        );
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
        let inbound = source::Inbound::Plain(endpoint::Endpoint::Tcp(socket));
        let (tx, events) = mpsc::sync_channel(4);
        let sink = EventSink::new(tx);
        let mut slot = Slot::register(
            &inbound,
            crate::blocking::listener::Registration::Head,
            hand::clock(),
        );
        slot.whose.events = sink.weak();
        let slot = Arc::new(slot);
        hand::reset();
        let config = Config {
            transport: crate::TransportConfig {
                clocks: clocks(),
                ..Default::default()
            },
            ..Config::default()
        };
        let driver = Driver::attached(config.clone(), clock(), &slot);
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
        app.routes.add(
            method,
            "/",
            crate::BodyLimit(9),
            crate::web::Handler::future(|_| async {
                Reply::reader(crate::FinalStatus::OK, None, &b"all of it"[..])
            }),
        );
    }
    let mut config = Config::default();
    config.transport.linger_timeout = straumr_base::time::Timeout::After(ms(1000));
    config.transport.clocks = clocks();
    let serve = |input, finish: &dyn Fn(Duration) -> io::Result<()>| {
        let stream = Leaver {
            input,
            then: input
                .starts_with(b"POST")
                .then_some(io::ErrorKind::WouldBlock),
            finish,
        };
        hand::reset();
        let (info, sink) = (ContextInfo::default(), EventSink::default());
        crate::web::serve_connection(stream, &app, config.clone(), info, sink.into()).err()
    };
    let old = b"GET / HTTP/1.0\r\n\r\n";
    for kind in GONE {
        assert!(serve(GET, &|_| Err(kind.into())).is_none());
        let ended = serve(old, &|_| Err(kind.into())).unwrap();
        let cause = crate::FailureCause::Transport;
        assert_eq!((ended.phase, ended.cause), (Phase::Response, cause));
    }
    // Longer than there would be for a mere goodbye, but not for ever.
    let (given, done) = (Cell::new(Duration::ZERO), Cell::new(clock()));
    let slow = |left| {
        given.set(left);
        hand::pass(ms(2000));
        done.set(clock());
        Ok(())
    };
    assert_eq!(serve(GET, &slow).unwrap().phase, Phase::Linger);
    assert_eq!(given.get(), ms(1000));
    assert!(serve(old, &slow).is_none());
    assert_eq!(
        given.get(),
        config.transport.write_timeout.expect("finite test budget")
    );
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
    assert_eq!(clock() - done.get(), Some(ms(1000)));
}
