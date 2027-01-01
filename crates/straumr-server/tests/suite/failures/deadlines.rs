use super::*;
use crate::script::{Script, Wire};
use straumr_base::time::Remaining;

#[test]
fn a_deadline_checks_the_driver_even_in_a_nested_app() {
    use straumr_server::InvalidSetting;

    let request = || {
        Request::build(Method::GET, "/ok")
            .header("host", "a")
            .body("")
            .unwrap()
    };
    let check = |reply: &Reply| {
        assert_eq!(reply.response().status(), 500);
        assert!(!reply.outcome().timed_out());
        assert_eq!(
            reply.outcome().failure().and_then(InvalidSetting::of),
            Some(InvalidSetting::RequestTimeoutWithoutTokio)
        );
    };
    for budget in [Duration::ZERO.into(), straumr_base::time::Timeout::Off] {
        let mut inner = App::default();
        inner.request_timeout(budget);
        inner.routes.add(
            Method::GET,
            "/ok",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async { ok() }),
        );
        check(&inner.call_blocking(request()));
        let inner = Arc::new(inner);
        let mut outer = App::default();
        outer.routes.layer(move |req, _| {
            let inner = Arc::clone(&inner);
            async move { inner.call(req).await }
        });
        check(&outer.call_blocking(request()));
        let reply = block_on(outer.call(request()));
        assert_eq!(reply.outcome().timed_out(), budget.is_zero());
        assert_eq!(
            reply.response().status().as_u16(),
            if budget.is_zero() { 503 } else { 200 }
        );

        let stream = crate::script::Wire(Memory::new(GET.as_bytes()));
        let output = Arc::clone(&stream.0.out);
        let served = web::serve_connection(
            stream,
            &outer,
            Config::default(),
            ContextInfo::default(),
            Default::default(),
        );
        assert!(served.unwrap().is_none());
        assert!(
            output
                .lock()
                .unwrap()
                .concat()
                .starts_with(b"HTTP/1.1 500 ")
        );
        let (response, _) = serve(false, outer, |_| {}, |addr| ask(addr, GET.as_bytes(), true));
        assert!(response.starts_with("HTTP/1.1 500 "));
    }
}

/// The error of another connection, whose budget has run out.
fn spent() -> io::Error {
    let mut config = Config::default();
    config.transport.write_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
    let other = crate::script::Wire(Memory::new(GET.as_bytes()));
    let info = ContextInfo::default();
    let served = web::serve_connection(other, &App::default(), config, info, Default::default());
    served.err().unwrap().into()
}

/// A stream of the caller's that says nothing more after its input, or passes on what
/// another connection has said. Whoever waits for more has waited for [`SHORT`] by the clock.
struct Relay {
    wire: Memory,
    clock: Arc<HandClock>,
    fails: bool,
}
impl Relay {
    fn next(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.wire.input.is_empty() {
            return self.wire.receive(buf, patience());
        }
        if self.fails {
            return Err(spent());
        }
        self.clock.advance(SHORT);
        Err(ErrorKind::WouldBlock.into())
    }
}
impl Script for Relay {
    fn receive(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        self.next(buf)
    }
    fn send(&mut self, data: &[u8], left: Remaining) -> io::Result<usize> {
        self.wire.send(data, left)
    }
}
impl tokio::io::AsyncRead for Relay {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.next(buf.initialize_unfilled()) {
            // The driver's own timer comes back to it.
            Err(error) if error.kind() == ErrorKind::WouldBlock => Poll::Pending,
            read => {
                buf.advance(read?);
                Poll::Ready(Ok(()))
            }
        }
    }
}
impl tokio::io::AsyncWrite for Relay {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.wire.send(data, Remaining::For(patience())))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A 408 is for a budget of the very connection. A stream that passes on the timeout of
/// another has failed.
#[test]
fn the_expired_budget_of_another_connection_is_a_failure_of_the_stream() {
    use crate::drivers::Caller as Driver;
    let partial = [
        ("GET / HT", Phase::Head),
        (
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabc",
            Phase::Body,
        ),
    ];
    for &driver in Driver::ALL {
        for (input, phase) in partial {
            for fails in [true, false] {
                let at = format!("{driver:?} {phase:?} fails={fails}");
                let wire = Memory::new(input.as_bytes());
                let out = Arc::clone(&wire.out);
                let clock = HandClock::new();
                let mut config = Config::default();
                config.transport.clocks.monotonic = Some(clock.handle());
                let relay = Relay { wire, clock, fails };
                // No budget of this connection can be up if the stream fails.
                let budget = if fails {
                    straumr_base::time::Timeout::Off
                } else {
                    straumr_base::time::Timeout::After(SHORT)
                };
                config.exchange.head_timeouts.head = budget;
                config.upload_timeout = budget;
                config.transport.linger_timeout =
                    straumr_base::time::Timeout::After(Duration::ZERO);
                let mut app = App::default();
                app.routes.add(
                    Method::POST,
                    "/",
                    BodyLimit(9),
                    straumr_server::web::Handler::future(|req| async {
                        req.body().collect(BodyLimit(9)).await.map(|_| ok())
                    }),
                );
                let info = ContextInfo::default();
                let events = EventSink::default();
                let ended = match driver {
                    Driver::Callback => {
                        let config = blocking::Config {
                            exchange: config.exchange,
                            transport: config.transport,
                            body_timeout: budget,
                            ..blocking::Config::default()
                        };
                        blocking::serve_connection(
                            Wire(relay),
                            config,
                            straumr_server::ConnectionInfo::default(),
                            events,
                            |_| {
                                Decision::ReadBody(
                                    |body: Result<Vec<u8>, straumr_server::ReceiveError>| {
                                        body.map_or_else(|e| Response::new(e.status()), |_| ok())
                                    },
                                )
                            },
                        )
                    }
                    Driver::Web => {
                        web::serve_connection(Wire(relay), &app, config, info, events.into())
                            .map(drop)
                    }
                    Driver::Tokio => tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(runtime::serve_connection(
                            runtime::Opening::new(config).cleartext(relay),
                            &app,
                            info,
                            events.into(),
                        ))
                        .map(drop),
                };
                let out = String::from_utf8(out.lock().unwrap().concat()).unwrap();
                if fails {
                    assert_eq!(out, "", "{at}");
                    let ended = ended.unwrap_err();
                    // Of the client's side, as any timeout that a stream reports.
                    let told = (ended.phase, ended.cause, ended.error.kind());
                    let expected = (phase, FailureCause::Timeout, ErrorKind::TimedOut);
                    assert_eq!(told, expected, "{at}");
                } else {
                    assert!(out.starts_with("HTTP/1.1 408 "), "{at}: {out}");
                }
            }
        }
    }
}

/// What the hook and an upgraded session return is theirs, though the hook has
/// heard of a budget and the session of the end of the connection.
#[test]
fn the_callbacks_of_a_tokio_server_answer_for_themselves() {
    for hook in [true, false] {
        let listener = TcpListener::loopback();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::takeover_tokio(Response::switching_protocols("demo"), |_| async {
                    Err(Cancelled::ConnectionDeadline.into())
                })
            }),
        );
        let (tx, events) = mpsc::sync_channel(8);
        let server = runtime::Server::new(app).with_events(tx);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let client = tokio::task::spawn_blocking(move || {
                if hook {
                    return hung_up_on(addr);
                }
                let wire =
                    "GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n";
                ask(addr, wire.as_bytes(), false);
            });
            let accept = move |socket, opening: runtime::Opening| async move {
                if !hook {
                    return Ok(opening.cleartext(socket));
                }
                // The budget of something else it does meanwhile.
                Err(spent())
            };
            let stop = async { client.await.unwrap() };
            server.tcp_with(listener, stop, accept).await.unwrap();
        });
        let failed = failures(without_the_end(events));
        let expected = if hook {
            (Phase::Handshake, FailureCause::Application)
        } else {
            // A callback can hand back another connection's cancellation.
            // This connection's deadline has not expired.
            (Phase::Upgrade, FailureCause::Application)
        };
        assert_eq!(failed.len(), 1);
        assert_eq!((failed[0].0, failed[0].1), expected);
        assert_eq!(failed[0].2.kind(), ErrorKind::TimedOut);
    }
}
