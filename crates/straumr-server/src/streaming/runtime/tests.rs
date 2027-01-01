use super::*;
use crate::StopSource;
use crate::{Cancelled, InvalidSetting};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use {crate::clock::hand, straumr_test_host::AskedClock};

#[tokio::test]
async fn an_interruption_retries_inside_the_original_wait() {
    for expire in [false, true] {
        let mut attempts = 0;
        let until = hand::now() + Duration::from_secs(1);
        let cfg = crate::TransportConfig {
            clocks: hand::clocks(),
            connection_timeout: straumr_base::time::Timeout::Off,
            ..Default::default()
        };
        let life = Life::own(&cfg, hand::now(), Whose::default(), Default::default());
        let result = timed(&life, Wait(Deadline::At(until), Budget::Head), |_| {
            attempts += 1;
            if attempts == 1 {
                if expire {
                    hand::set(until);
                }
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            Poll::Ready(Ok(17))
        })
        .await;
        if expire {
            assert!(matches!(result, Err(Halt::Budget(Budget::Head))));
            assert_eq!(attempts, 1);
        } else {
            assert_eq!(result.unwrap(), 17);
            assert_eq!(attempts, 2);
        }
    }
}

#[tokio::test]
async fn lingering_never_reads_past_eof() {
    struct Input(&'static [u8], bool);
    impl AsyncRead for Input {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            assert!(!self.1, "read past EOF");
            self.1 = self.0.is_empty();
            let n = buf.remaining().min(self.0.len());
            buf.put_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }
    let input = Input(b"GET / HTTP/1.1\r\n", false);
    let mut response = Vec::new();
    let upgrade = serve_connection(
        Opening::new(Config::default()).cleartext(tokio::io::join(input, &mut response)),
        &App::default(),
        ContextInfo::default(),
        Default::default(),
    )
    .await
    .unwrap();
    assert!(upgrade.is_none());
    drop(upgrade);
    assert!(response.starts_with(b"HTTP/1.1 400 "));
}

/// A client that has ended its input, and what comes of the server's own end.
struct Gone {
    input: &'static [u8],
    /// Without one that end waits for ever.
    error: Option<fn() -> io::Error>,
    /// Has the server stop as it ends its output, which goes well then without an error.
    stop: Option<StopSource>,
    /// It has not ended its input, and says nothing more.
    stays: bool,
    /// The server has begun to end its output.
    ends: Arc<Notify>,
}
impl AsyncRead for Gone {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.stays && self.input.is_empty() {
            return Poll::Pending;
        }
        buf.put_slice(std::mem::take(&mut self.input));
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Gone {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.ends.notify_one();
        if let Some(stop) = &self.stop {
            stop.stop();
        }
        match self.error {
            Some(error) => Poll::Ready(Err(error())),
            None if self.stays => Poll::Ready(Ok(())),
            None => Poll::Pending,
        }
    }
}
/// Its reply to HTTP/1.0 ends with the connection.
fn unmeasured() -> (App, &'static [u8]) {
    let mut app = App::default();
    app.routes.add(
        crate::Method::GET,
        "/",
        crate::BodyLimit(0),
        crate::web::Handler::future(|_| async {
            let response = crate::FinalStatus::OK;
            crate::streaming::Reply::reader(response, None, &b"all of it"[..])
        }),
    );
    (app, b"GET / HTTP/1.0\r\n\r\n")
}

/// Nor is one that finds the client gone, whether there is a stop or not. What a reply
/// needs of it has failed in any case.
#[tokio::test]
async fn a_goodbye_that_fails_during_a_stop_is_no_failure() {
    let (app, old) = unmeasured();
    let errors: [(fn() -> io::Error, bool); 5] = [
        (|| io::ErrorKind::NotConnected.into(), true),
        (|| io::ErrorKind::ConnectionReset.into(), true),
        (|| io::ErrorKind::BrokenPipe.into(), true),
        (
            || straumr_host::stream::over(io::ErrorKind::TimedOut.into()),
            false,
        ),
        (|| io::ErrorKind::PermissionDenied.into(), false),
    ];
    for (error, left) in errors {
        // The stop is there from the start, or comes with the goodbye.
        for (stop, early, input) in [
            (false, false, &b""[..]),
            (true, true, b""),
            (true, false, b""),
            (false, false, old),
            (true, false, old),
        ] {
            let source = StopSource::new();
            if early {
                source.stop();
            }
            let info = ContextInfo {
                stop: source.token(),
                ..ContextInfo::default()
            };
            let stream = Gone {
                input,
                error: Some(error),
                stop: stop.then_some(source),
                stays: false,
                ends: Arc::default(),
            };
            let (tx, events) = std::sync::mpsc::sync_channel(4);
            let sink = EventSink::new(tx);
            let served = serve_connection(
                Opening::new(Config::default()).cleartext(stream),
                &app,
                info,
                sink.into(),
            );
            let ended = served.await.err().map(|ended| ended.phase);
            let expected = if input.is_empty() {
                (!stop && !left).then_some(Phase::Linger)
            } else {
                Some(Phase::Response)
            };
            assert_eq!(ended, expected, "stop={stop} {early} {:?}", error());
            assert_eq!(events.try_iter().count(), 0);
        }
    }
}

/// The rest of an upload that nobody wants does not come. The server waits for that no
/// longer than it says, which is told unless it is on its way out.
#[tokio::test]
async fn a_stop_excuses_what_goes_wrong_behind_the_goodbye() {
    let app = App::default();
    for stop in [false, true] {
        let source = StopSource::new();
        let info = ContextInfo {
            stop: source.token(),
            ..ContextInfo::default()
        };
        let stream = Gone {
            input: b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n",
            error: None,
            stop: stop.then_some(source),
            stays: true,
            ends: Arc::default(),
        };
        let mut config = Config::default();
        config.transport.linger_timeout =
            straumr_base::time::Timeout::After(Duration::from_millis(20));
        let (tx, events) = std::sync::mpsc::sync_channel(4);
        let served = serve_connection(
            Opening::new(config).cleartext(stream),
            &app,
            info,
            EventSink::new(tx).into(),
        )
        .await;
        assert!(served.is_ok());
        let told: Vec<_> = events.try_iter().collect();
        if stop {
            assert!(told.is_empty(), "{told:?}");
        } else {
            let [ListenerEvent::Failure { phase, cause, .. }] = &told[..] else {
                panic!("{told:?}");
            };
            let expected = (Phase::Linger, crate::FailureCause::Timeout);
            assert_eq!((*phase, *cause), expected);
        }
    }
}

/// Whoever drops the task of a connection goes by its phase, and there is no error then.
#[tokio::test]
async fn a_reply_that_waits_for_its_end_is_not_over() {
    let (app, old) = unmeasured();
    let measured = b"GET /none HTTP/1.0\r\n\r\n";
    for (input, expected) in [(old, Phase::Response), (measured, Phase::Linger)] {
        let life = Life::default();
        let wake = Arc::default();
        let host = Host {
            tcp: Below::Nothing,
            life: life.clone(),
            wake,
            owner: Caller,
            threads: &Threads::shared(),
            known: &Established::Cleartext,
        };
        let stream = Gone {
            input,
            error: None,
            stop: None,
            stays: false,
            ends: Arc::default(),
        };
        let ends = Arc::clone(&stream.ends);
        let (info, cfg) = (ContextInfo::default(), Config::default());
        let serving = connection(stream, &app, &cfg, info, host);
        let waits_for_its_end = async {
            tokio::select! {
                biased;
                _ = straumr_test_support::when_woken(serving) => panic!("it is over"),
                () = ends.notified() => {}
            }
        };
        straumr_test_support::woken_within(straumr_test_support::patience(), waits_for_its_end)
            .await
            .unwrap();
        let phase = life.current();
        assert_eq!(phase, expected);
        assert_eq!(phase.waits(), expected == Phase::Linger);
    }
}

/// Its heartbeat is always due, on a clock that stands still. The turn goes back to the
/// runtime, which comes again without a call from the source.
#[tokio::test]
async fn a_source_in_the_middle_of_an_event_is_polled_again_and_keeps_nobody() {
    use crate::streaming::{Reply, sse};
    use crate::{BodyLimit, Method, clock::hand};
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async { Reply::sse(sse::Unfinished::default()) }),
    );
    let mut config = Config {
        silence: straumr_base::time::Timeout::After(Duration::from_nanos(1)),
        ..Config::default()
    };
    config.transport.clocks = hand::clocks();
    let stream = Gone {
        input: b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        error: None,
        stop: None,
        stays: true,
        ends: Arc::default(),
    };
    let (info, sink) = (ContextInfo::default(), EventSink::default());
    let mut serving = std::pin::pin!(serve_connection(
        Opening::new(config).cleartext(stream),
        &app,
        info,
        sink.into()
    ));
    let calls = Arc::new(sse::Calls::default());
    let waker = std::task::Waker::from(Arc::clone(&calls));
    for polls in 1..4 {
        let polled = serving.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        assert_eq!(calls.count(), polls);
    }
    // Which ends once the time moves.
    hand::pass(Duration::from_secs(1));
    let polled = serving.as_mut().poll(&mut Context::from_waker(&waker));
    let Poll::Ready(Err(ended)) = polled else {
        panic!("it was silent for too long")
    };
    assert_eq!(ended.cause, crate::FailureCause::Application);
}

/// The caller of `serve_connection` may have dropped its source long ago.
#[tokio::test]
async fn a_source_that_is_gone_is_no_stop() {
    use tokio::io::{AsyncReadExt, duplex};
    for stop in [false, true] {
        let source = StopSource::new();
        let info = ContextInfo {
            stop: source.token(),
            ..ContextInfo::default()
        };
        if stop {
            source.stop();
        }
        drop(source);
        let (stream, mut peer) = duplex(4096);
        let app = App::default();
        let served = serve_connection(
            Opening::new(Config::default()).cleartext(stream),
            &app,
            info,
            Default::default(),
        );
        let client = async move {
            let mut response = Vec::new();
            if !stop {
                // In two parts, so that the driver waits with half a head.
                peer.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
                tokio::task::yield_now().await;
                peer.write_all(b"Host: a\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
            peer.read_to_end(&mut response).await.unwrap();
            response
        };
        let both = async { straumr_test_support::join_woken!(served, client) };
        let (served, response) =
            straumr_test_support::woken_within(straumr_test_support::patience(), both)
                .await
                .expect("it goes on");
        assert!(served.unwrap().is_none());
        if stop {
            assert!(response.is_empty());
        } else {
            assert!(response.starts_with(b"HTTP/1.1 404 "));
        }
    }
}

#[tokio::test]
async fn web_driver_expiry_inside_a_handler_prevents_output() {
    use crate::{BodyLimit, FailureCause, FinalStatus, Method, Response};
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    cfg.transport.connection_timeout = straumr_base::time::Timeout::After(Duration::from_secs(1));
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            hand::pass(Duration::from_secs(1));
            Response::new(FinalStatus::OK)
        }),
    );
    let mut output = Vec::new();
    let stream = tokio::io::join(&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &mut output);
    let failed = serve_connection(
        Opening::new(cfg).cleartext(stream),
        &app,
        ContextInfo::default(),
        Default::default(),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(failed.phase, Phase::Connection);
    assert_eq!(
        failed.cause,
        FailureCause::Cancelled(Cancelled::ConnectionDeadline)
    );
    assert!(output.is_empty());
}

/// Each event waits for most of the time, and is taken then. In the end the client takes nothing.
#[tokio::test]
async fn a_client_that_takes_each_event_has_the_time_anew_for_the_next() {
    use crate::{BodyLimit, FailureCause, Method, streaming::Reply};
    use futures_lite::StreamExt as _;
    use tokio::io::AsyncReadExt;
    const EVENT: usize = 300;
    let (events, source) = async_channel::unbounded::<Vec<u8>>();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(move |_| {
            let source = Box::pin(source.clone()).map(Ok);
            async { Reply::chunks(crate::FinalStatus::OK, None, source) }
        }),
    );
    let mut cfg = Config {
        silence: straumr_base::time::Timeout::Off,
        ..Config::default()
    };
    cfg.transport.clocks = hand::clocks();
    cfg.transport.write_timeout = straumr_base::time::Timeout::After(Duration::from_secs(10));
    let (stream, mut peer) = tokio::io::duplex(256);
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let served = serve_connection(
        Opening::new(cfg).cleartext(stream),
        &app,
        ContextInfo::default(),
        Default::default(),
    );
    let mut served = std::pin::pin!(served);
    assert!(poll_once(served.as_mut()).await.is_none());
    let mut out = [0; 1024];
    for _ in 0..4 {
        events.try_send(vec![7; EVENT]).unwrap();
        assert!(poll_once(served.as_mut()).await.is_none());
        hand::pass(Duration::from_secs(6));
        while let Some(read) = poll_once(peer.read(&mut out)).await {
            assert!(read.unwrap() > 0);
            assert!(poll_once(served.as_mut()).await.is_none());
        }
        hand::pass(Duration::from_secs(60));
    }
    events.try_send(vec![7; EVENT]).unwrap();
    for ends in [false, true] {
        assert!(poll_once(served.as_mut()).await.is_none());
        hand::pass(Duration::from_secs(5));
        if ends {
            let failed = poll_once(served.as_mut()).await.unwrap().err().unwrap();
            assert_eq!(failed.phase, Phase::Response);
            assert_eq!(failed.cause, FailureCause::Timeout);
        }
    }
}

/// The time of the connection is up while nothing is asked of it, or while a head is on its way.
#[tokio::test]
#[cfg(feature = "h2")]
async fn a_connection_that_expires_while_nothing_is_asked_has_not_failed() {
    use crate::FailureCause;
    use crate::h2::conn::{ClientConn, Config as Http2Config};
    let silent = ClientConn::new(Http2Config::default()).output().to_vec();
    assert!(silent.starts_with(straumr_http_core::H2_PREFACE));
    // All but the last byte of the first head.
    let mut first = ClientConn::new(Http2Config::default());
    first
        .send_request(
            &h2::tests::parts(crate::Method::GET),
            straumr_http_core::h2::conn::AfterHeaders::End,
        )
        .unwrap();
    let first = first.output()[..first.output().len() - 1].to_vec();
    let preface = |headers: bool| {
        let mut client = ClientConn::new(Http2Config::default());
        client
            .send_request(
                &h2::tests::parts(crate::Method::GET),
                straumr_http_core::h2::conn::AfterHeaders::End,
            )
            .unwrap();
        let mut wire = client.output().to_vec();
        client.consume_output(wire.len()).unwrap();
        if headers {
            // All but the last byte of another head.
            client
                .send_request(
                    &h2::tests::parts(crate::Method::GET),
                    straumr_http_core::h2::conn::AfterHeaders::End,
                )
                .unwrap();
            wire.extend_from_slice(&client.output()[..client.output().len() - 1]);
        }
        wire
    };
    let request = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
    let half = [&request[..], b"GET / HT"].concat();
    for (input, begun) in [
        // Nothing has ever been asked of it.
        (Vec::new(), false),
        (b"\r\n".to_vec(), false),
        (silent, false),
        (b"GET / HT".to_vec(), true),
        (first, true),
        (request, false),
        (half, true),
        (preface(false), false),
        (preface(true), true),
    ] {
        let app = App::default();
        let mut cfg = Config::default();
        cfg.transport.clocks = hand::clocks();
        cfg.http2 = Some(crate::streaming::Http2::default().with_prior_knowledge(true));
        cfg.transport.connection_timeout =
            straumr_base::time::Timeout::After(Duration::from_secs(5));
        let (stream, mut peer) = tokio::io::duplex(1 << 16);
        peer.write_all(&input).await.unwrap();
        let info = ContextInfo::default();
        let served = serve_connection(
            Opening::new(cfg).cleartext(stream),
            &app,
            info,
            Default::default(),
        );
        let mut served = std::pin::pin!(served);
        for _ in 0..3 {
            assert!(poll_once(served.as_mut()).await.is_none());
        }
        hand::pass(Duration::from_secs(5));
        let ended = poll_once(served.as_mut()).await.unwrap();
        let cause = ended.err().map(|failed| failed.cause);
        let over = FailureCause::Cancelled(Cancelled::ConnectionDeadline);
        assert_eq!(cause, begun.then_some(over), "{input:?}");
    }
}

/// Two of them look at the clock, the read and whoever has the time of the whole connection. It does
/// not matter which of their looks is the first that finds it up.
#[tokio::test]
#[cfg(feature = "h2")]
async fn an_idle_connection_has_not_failed_whoever_finds_its_time_up() {
    use crate::h2::conn::{ClientConn, Config as Http2Config};
    let silent = ClientConn::new(Http2Config::default()).output().to_vec();
    for input in [&b""[..], b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", &silent] {
        // The first look is that from which its time runs.
        for late in 1..80 {
            // The first poll is to find the input, which it does not once the turn of the task is up.
            tokio::task::yield_now().await;
            let asked = std::sync::atomic::AtomicUsize::new(0);
            let answered = Arc::new(AtomicBool::new(input.is_empty() || input == silent));
            let known = Arc::clone(&answered);
            // Not before the reply is out: it would be cut off otherwise.
            let clock = straumr_test_host::SkewedClock::new(move || {
                let counts = known.load(Ordering::SeqCst);
                let n = asked.fetch_add(usize::from(counts), Ordering::SeqCst);
                Duration::from_secs(if counts && n >= late { 7200 } else { 0 })
            });
            let mut cfg = Config::default();
            cfg.transport.clocks.monotonic = Some(clock.handle());
            cfg.exchange.head_timeouts = crate::HeadTimeouts {
                head: straumr_base::time::Timeout::Off,
                idle: None,
            };
            cfg.http2 = Some(crate::streaming::Http2::default().with_prior_knowledge(true));
            cfg.transport.connection_timeout =
                straumr_base::time::Timeout::After(Duration::from_secs(3600));
            let (stream, mut peer) = tokio::io::duplex(1 << 16);
            peer.write_all(input).await.unwrap();
            let app = App::default();
            let info = ContextInfo::default();
            let served = serve_connection(
                Opening::new(cfg).cleartext(stream),
                &app,
                info,
                Default::default(),
            );
            let mut served = std::pin::pin!(served);
            let mut ended = None;
            for _ in 0..200 {
                ended = poll_once(served.as_mut()).await;
                if ended.is_some() {
                    break;
                }
                answered.store(true, Ordering::SeqCst);
            }
            let ended = ended.expect("its time is up");
            assert!(ended.is_ok(), "{late} {input:?} {:?}", ended.err());
        }
    }
}

#[tokio::test]
async fn a_connection_that_expires_in_a_source_poll_is_neither_silent_nor_disconnected() {
    use crate::{BodyLimit, FailureCause, FinalStatus, Method, streaming::Reply};

    struct Late(bool);
    impl futures_lite::AsyncRead for Late {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            hand::pass(Duration::from_secs(1));
            if self.0 {
                Poll::Ready(Ok(0))
            } else {
                Poll::Pending
            }
        }
    }

    for ready in [true, false] {
        let mut cfg = Config {
            on_disconnect: crate::streaming::OnDisconnect::EndReply,
            silence: straumr_base::time::Timeout::After(Duration::from_secs(1)),
            ..Config::default()
        };
        cfg.transport.clocks = hand::clocks();
        cfg.transport.connection_timeout = cfg.silence;
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(move |_| async move {
                Reply::stream(FinalStatus::OK, None, Late(ready))
            }),
        );
        // A look behind the request would find EOF.
        let stream = tokio::io::join(&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], tokio::io::sink());
        let info = ContextInfo::default();
        let served = serve_connection(
            Opening::new(cfg).cleartext(stream),
            &app,
            info,
            Default::default(),
        );
        let failed = served.await.err().unwrap();
        assert_eq!(failed.phase, Phase::Connection);
        assert_eq!(
            failed.cause,
            FailureCause::Cancelled(Cancelled::ConnectionDeadline)
        );
    }
}

#[tokio::test]
async fn web_driver_expiry_while_pending_prevents_another_poll() {
    let end = Deadline::after(hand::now(), Duration::from_secs(1));
    let task = async {
        hand::pass(Duration::from_secs(1));
        tokio::task::yield_now().await;
        panic!("continued after deadline");
    };
    assert!(within(&hand::clock(), end, task).await.is_none());
}

#[tokio::test]
async fn web_driver_cancelling_the_listener_signals_its_workers() {
    use crate::{BodyLimit, FinalStatus, Method, Response};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::blocking(move |req| {
            tx.try_send(req.info().clone()).unwrap();
            Response::new(FinalStatus::OK)
        }),
    );
    let serving = tokio::spawn(Server::new(app).tcp(listener, std::future::pending()));
    let mut peer = TcpStream::connect(addr).await.unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let info = straumr_test_support::woken_within(straumr_test_support::patience(), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!info.stop.stopping());
    serving.abort();
    assert!(serving.await.unwrap_err().is_cancelled());
    assert!(info.stop.stopping());
}

#[tokio::test]
async fn web_driver_partial_writes_share_one_block_budget() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    struct Partial(usize);
    impl AsyncWrite for Partial {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0 += 1;
            hand::pass(Duration::from_secs(1));
            Poll::Ready(Ok(1))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    for total in [true, false] {
        let mut cfg = Config::default();
        cfg.transport.clocks = hand::clocks();
        let budget = Duration::from_secs(3);
        if total {
            cfg.transport.connection_timeout = straumr_base::time::Timeout::After(budget);
        } else {
            cfg.transport.write_timeout = straumr_base::time::Timeout::After(budget);
        }
        let mut output = Partial(0);
        let stream = tokio::io::join(&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &mut output);
        let failed = serve_connection(
            Opening::new(cfg).cleartext(stream),
            &App::default(),
            ContextInfo::default(),
            Default::default(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(output.0, 3);
        assert_eq!(
            failed.phase,
            if total {
                Phase::Connection
            } else {
                Phase::Response
            }
        );
    }
}

/// Takes whatever it is given, and says that it was one byte more.
struct Boast(usize);
impl AsyncWrite for Boast {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0 += 1;
        Poll::Ready(Ok(data.len() + 1))
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.iter().map(|part| part.len()).sum::<usize>() + 1))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
/// How much the stream was offered that has said too much.
fn offered(error: &io::Error) -> usize {
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let count = error.get_ref().unwrap();
    let count = count.downcast_ref::<straumr_base::BadCount>().unwrap();
    assert_eq!(count.transfer, straumr_base::Transfer::Write);
    assert_eq!(count.reported, count.offered + 1);
    count.offered
}

#[tokio::test]
async fn a_stream_that_says_it_took_too_much_ends_its_connection() {
    let http1 = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
    #[cfg(not(feature = "h2"))]
    let http2 = None;
    #[cfg(feature = "h2")]
    let http2 = Some({
        let client = crate::h2::conn::ClientConn::new(crate::h2::conn::Config::default());
        client.output().to_vec()
    });
    for input in [Some(http1), http2].into_iter().flatten() {
        let mut cfg = Config::default();
        #[cfg(feature = "h2")]
        {
            cfg.http2 = Some(crate::streaming::Http2::default().with_prior_knowledge(true));
        }
        cfg.transport.connection_timeout = straumr_base::time::Timeout::Off;
        let mut output = Boast(0);
        let failed = serve_connection(
            Opening::new(cfg).cleartext(tokio::io::join(&input[..], &mut output)),
            &App::default(),
            ContextInfo::default(),
            Default::default(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(failed.cause, crate::FailureCause::Transport);
        assert!(offered(&failed.error) > 0);
        assert_eq!(output.0, 1, "written to again");
    }
}

/// Puts a larger buffer, which is full, in the place of the one that it was given.
struct Swap;
impl AsyncRead for Swap {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        *buf = ReadBuf::new(vec![0; buf.capacity() + 1].leak());
        buf.set_filled(buf.capacity());
        Poll::Ready(Ok(()))
    }
}
#[tokio::test]
async fn a_stream_reads_no_more_than_there_was_room_for() {
    let mut inlet = Inlet::default();
    let read = poll_fn(|cx| inlet.poll_read(cx, &mut Swap, &mut [0; 4])).await;
    let error = read.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let count = error.get_ref().unwrap();
    let count = count.downcast_ref::<straumr_base::BadCount>().unwrap();
    assert_eq!(count.transfer, straumr_base::Transfer::Read);
    assert_eq!((count.offered, count.reported), (4, 5));
}

/// What counts is the part of the output that the stream was given. Only on Windows is that less
/// than all of it.
#[tokio::test]
async fn a_stream_is_held_to_what_it_was_given() {
    let data = vec![0; 1 << 22];
    let given = crate::blocking::endpoint::first(&data).len();
    assert_eq!(given < data.len(), cfg!(windows));
    let mut stream = Boast(0);
    let wrote = poll_fn(|cx| poll_write(&mut stream, cx, &data)).await;
    assert_eq!(offered(&wrote.unwrap_err()), given);

    // That of an upgraded connection, with a time for its writes and without.
    for paced in [false, true] {
        let mut stream = Stream::new(tokio::io::join(tokio::io::empty(), Boast(0)));
        if paced {
            stream = stream.taken(&crate::TransportConfig::default(), None);
        }
        assert_eq!(offered(&stream.write(b"abc").await.unwrap_err()), 3);
        let parts = [io::IoSlice::new(b"ab"), io::IoSlice::new(b"cde")];
        let wrote = stream.write_vectored(&parts).await;
        assert_eq!(offered(&wrote.unwrap_err()), 5);
    }
}

/// The stop comes while the clock is asked for the nth time after the request
/// has been read. The third time the application has it.
#[tokio::test]
async fn no_request_is_served_once_the_stop_is_there() {
    use crate::{BodyLimit, FinalStatus, Method, Response};
    use std::cell::{Cell, RefCell};
    thread_local! {
        static STOP: RefCell<Option<StopSource>> = const { RefCell::new(None) };
        /// How often to ask the clock until then, once the input is read.
        static ASKED: Cell<Option<u32>> = const { Cell::new(None) };
    }
    let clock = AskedClock::new(|| {
        if let Some(left) = ASKED.get() {
            ASKED.set(left.checked_sub(1));
            if left == 0 {
                STOP.with_borrow(|stop| stop.as_ref().unwrap().stop());
            }
        }
    });
    struct Input(&'static [u8], u32);
    impl AsyncRead for Input {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.0.is_empty() {
                ASKED.set(Some(self.1));
            }
            buf.put_slice(std::mem::take(&mut self.0));
            Poll::Ready(Ok(()))
        }
    }
    let good: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let bad: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
    for (input, asked, answered, failed) in [
        (good, 0, false, false),
        (good, 1, false, false),
        (good, 2, true, false),
        // Judged all the same.
        (bad, 0, false, true),
    ] {
        let source = StopSource::new();
        let info = ContextInfo {
            stop: source.token(),
            ..ContextInfo::default()
        };
        STOP.set(Some(source));
        let mut cfg = Config::default();
        cfg.transport.clocks.monotonic = Some(clock.handle());
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(|_| async { Response::new(FinalStatus::OK) }),
        );
        let (tx, events) = std::sync::mpsc::sync_channel(4);
        let mut output = Vec::new();
        let stream = tokio::io::join(Input(input, asked), &mut output);
        let served = serve_connection(
            Opening::new(cfg).cleartext(stream),
            &app,
            info,
            EventSink::new(tx).into(),
        )
        .await;
        assert!(served.is_ok());
        assert!(ASKED.get().is_none(), "the stop never came");
        assert_eq!(!output.is_empty(), answered, "{asked}");
        assert_eq!(events.try_iter().count(), usize::from(failed), "{asked}");
    }
}

/// Two requests come in one read, and the stop with the nth look at the clock after that. A
/// request that the connection comes to later is refused, also behind one that it has taken.
#[tokio::test]
#[cfg(feature = "h2")]
async fn no_http2_request_is_taken_once_the_stop_is_there() {
    use crate::{
        BodyLimit, FinalStatus, Method, Response,
        h2::{
            ErrorCode,
            conn::{ClientConn, Event, RequestMarks, RequestParts, ResetCause},
            frame::StreamId,
        },
    };
    use std::cell::{Cell, RefCell};
    use straumr_http_core::{Authority, OriginForm, Scheme};
    thread_local! {
        static STOP: RefCell<Option<StopSource>> = const { RefCell::new(None) };
        static ASKED: Cell<Option<u32>> = const { Cell::new(None) };
    }
    let clock = AskedClock::new(|| {
        if let Some(left) = ASKED.get() {
            ASKED.set(left.checked_sub(1));
            if left == 0 {
                STOP.with_borrow(|stop| stop.as_ref().unwrap().stop());
            }
        }
    });
    struct Input(Vec<u8>, u32);
    impl AsyncRead for Input {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.0.is_empty() {
                ASKED.set(Some(self.1));
            }
            buf.put_slice(&std::mem::take(&mut self.0));
            Poll::Ready(Ok(()))
        }
    }
    let mut counts = Vec::new();
    for asked in 0.. {
        let source = StopSource::new();
        let info = ContextInfo {
            stop: source.token(),
            ..ContextInfo::default()
        };
        STOP.set(Some(source));
        let mut cfg = Config::default();
        cfg.transport.clocks.monotonic = Some(clock.handle());
        cfg.http2 = Some(crate::streaming::Http2::default().with_prior_knowledge(true));
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(|_| async { Response::new(FinalStatus::OK) }),
        );
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let mut ask = || {
            let parts = RequestParts {
                target: straumr_http_core::h2::conn::RequestTarget::origin(
                    Method::GET,
                    Scheme::Http,
                    Authority::parse("a").unwrap(),
                    OriginForm::parse("/").unwrap(),
                )
                .unwrap(),
                fields: &[],
                marks: RequestMarks::default(),
            };
            client
                .send_request(&parts, straumr_http_core::h2::conn::AfterHeaders::End)
                .unwrap()
        };
        let both: [StreamId; 2] = [ask(), ask()];
        let input = client.output().to_vec();
        client.consume_output(input.len()).unwrap();
        let mut output = Vec::new();
        let stream = tokio::io::join(Input(input, asked), &mut output);
        let served = serve_connection(
            Opening::new(cfg).cleartext(stream),
            &app,
            info,
            Default::default(),
        )
        .await;
        assert!(served.is_ok());
        if ASKED.take().is_some() {
            break;
        }
        let (mut wire, mut answered, mut refused) = (&output[..], Vec::new(), Vec::new());
        while !wire.is_empty() {
            wire = &wire[client.feed(wire)..];
            while let Some(event) = client.poll().unwrap() {
                match event {
                    Event::Response { stream, .. } => answered.push(stream),
                    Event::Reset { stream, outcome } => {
                        let cause = outcome.cause();
                        let expected = ResetCause::Peer(ErrorCode::REFUSED_STREAM);
                        assert_eq!(cause, expected);
                        refused.push(stream);
                    }
                    _ => {}
                }
            }
        }
        answered.sort_unstable_by_key(|stream| stream.value());
        let (first, rest) = both.split_at(answered.len());
        assert_eq!(answered, first, "{asked}");
        if !first.is_empty() {
            assert_eq!(refused, rest, "{asked}");
        }
        counts.push(answered.len());
    }
    assert!(counts.is_sorted(), "{counts:?}");
    counts.dedup();
    assert_eq!(counts, [0, 1, 2]);
}

/// Only the timer around a connection that waits gives way to a stop. Whoever
/// has a request keeps the time it was given, and what a stream says itself is
/// told, also if it looks like that.
#[test]
fn a_stop_hides_no_deadline_but_that_of_a_wait() {
    let over = || Unfinished::Over(Cancelled::ConnectionDeadline);
    let source = crate::StopSource::new();
    let cfg = crate::TransportConfig::default();
    let stopped = Life::own(&cfg, cfg.clocks.now(), Whose::default(), source.token());
    source.stop();
    let live = Life::default();
    for phase in [Phase::Handshake, Phase::Head, Phase::Linger] {
        stopped.phase(phase);
        live.phase(phase);
        assert!(stopped.interrupted(over()).is_none());
        assert!(live.interrupted(over()).is_some());
        let said = Unfinished::Failed(Cancelled::ConnectionDeadline.into());
        assert!(stopped.interrupted(said).is_some());
    }
    for phase in [Phase::Handler, Phase::Body, Phase::Response, Phase::Upgrade] {
        stopped.phase(phase);
        let failed = stopped.interrupted(over()).unwrap();
        assert_eq!(failed.phase, Some(Phase::Connection));
    }
}

/// The line of an HTTP/2 connection asks to be called again after an
/// interruption, and passes none on.
#[tokio::test]
#[cfg(feature = "h2")]
async fn an_interruption_is_no_error_to_http2() {
    use h2::Link as _;
    /// Every other call is interrupted.
    struct Fickle(bool);
    impl Fickle {
        fn call<T>(&mut self, done: T) -> Poll<io::Result<T>> {
            self.0 = !self.0;
            Poll::Ready(if self.0 {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(done)
            })
        }
    }
    impl AsyncRead for Fickle {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let read = self.call(());
            if matches!(read, Poll::Ready(Ok(()))) {
                buf.put_slice(b"x");
            }
            read
        }
    }
    impl AsyncWrite for Fickle {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.call(data.len())
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.call(())
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let info = ContextInfo::default();
    let socket = TaskWire {
        tcp: Below::Nothing,
        stream: Fickle(false),
        cfg: &Config::default(),
        stop: info.stop.stopped(),
        wake: Arc::default(),
        life: {
            let life = Life::default();
            life.phase(Phase::Head);
            life
        },
        owner: Caller,
        inlet: Inlet::default(),
    };
    let mut line = line::Line::new(socket);
    let mut buf = [0; 2];
    let calls = async {
        let wrote = poll_fn(|cx| line.poll_write(cx, b"ab")).await;
        assert!(matches!(wrote, Ok(crate::time::Step::Done(2))));
        assert!(matches!(
            poll_fn(|cx| line.poll_flush(cx)).await,
            Ok(crate::time::Step::Done(()))
        ));
        let read = poll_fn(|cx| line.poll_read(cx, &mut buf)).await;
        assert!(matches!(read, Ok(crate::time::Step::Done(1))));
    };
    // Whoever is interrupted is polled again without anybody else's doing.
    straumr_test_support::woken_within(straumr_test_support::patience(), calls)
        .await
        .unwrap();
}

/// The clock wakes the line after selection under the registry lock and
/// before the listener has called the selected connection's notification.
#[tokio::test]
#[cfg(feature = "h2")]
async fn h2_eviction_is_visible_before_notification() {
    use h2::Link as _;
    let info = ContextInfo::default();
    let place = Arc::new(Seat::alone(
        Tokio::default(),
        crate::test_key(1, 0),
        hand::clock(),
        Arc::default(),
    ));
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    let socket = TaskWire {
        tcp: Below::Nothing,
        stream: tokio::io::duplex(1).0,
        cfg: &cfg,
        stop: info.stop.stopped(),
        wake: Arc::clone(&place.handle),
        life: {
            let life = Life::task(
                &cfg.transport,
                hand::now(),
                Arc::clone(&place),
                info.whose(),
            );
            life.phase(Phase::Head);
            life
        },
        owner: Caller,
        inlet: Inlet::default(),
    };
    let mut line = line::Line::new(socket);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(place.idle(hand::now()));
    assert!(!line.socket.life.evicted());
    assert!(line.poll_evicted(&mut cx).is_pending());
    hand::pass(Duration::from_secs(1));
    let now = hand::now();
    let mut pending =
        crate::admission::AdmissionQueue::new(Default::default(), straumr_base::time::Timeout::Off);
    pending.push(now, now, ()).unwrap();
    // Split the two operations that Hall::evict normally performs together.
    assert_eq!(place.mark_evicted(pending.demand(), now), 1);
    assert!(line.socket.life.evicted());
    assert!(line.poll_evicted(&mut cx).is_pending());
    place.handle.notify_one();
    assert!(line.poll_evicted(&mut cx).is_ready());
    assert!(line.socket.life.evicted());
}

/// Whatever is there already is read into the buffers that there are.
#[tokio::test]
async fn idle_buffers_go_once_a_read_has_to_wait() {
    use tokio::io::AsyncWriteExt as _;
    let info = ContextInfo::default();
    let (mut peer, stream) = tokio::io::duplex(16);
    let mut socket = TaskWire {
        tcp: Below::Nothing,
        stream,
        cfg: &Config::default(),
        stop: info.stop.stopped(),
        wake: Arc::default(),
        life: {
            let life = Life::default();
            life.phase(Phase::Head);
            life
        },
        owner: Caller,
        inlet: Inlet::default(),
    };
    for early in [true, false] {
        let shrunk = AtomicBool::new(false);
        let mut buf = [0; 2];
        if early {
            peer.write_all(b"\r\n").await.unwrap();
        }
        {
            let mut shrink = || shrunk.store(true, Ordering::Relaxed);
            let read = socket.idle_read(&mut buf, Wait(Deadline::Never, Budget::Idle), &mut shrink);
            let mut read = std::pin::pin!(read);
            let done = poll_once(read.as_mut()).await;
            assert_eq!(done.is_some(), early);
            assert_eq!(shrunk.load(Ordering::Relaxed), !early);
            let n = match done {
                Some(done) => done,
                None => {
                    peer.write_all(b"\r\n").await.unwrap();
                    read.await
                }
            };
            assert_eq!(n.unwrap(), 2);
        }
        assert_eq!(&buf, b"\r\n");
    }
}

/// The block that input is read into was that of another connection before.
#[tokio::test]
async fn a_stream_sees_nothing_of_the_buffer_that_it_is_lent() {
    struct Nosy;
    impl AsyncRead for Nosy {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            assert!(buf.initialized().iter().all(|byte| *byte == 0));
            assert!(buf.initialize_unfilled().iter().all(|byte| *byte == 0));
            buf.put_slice(b"x");
            Poll::Ready(Ok(()))
        }
    }
    let mut buf = [7; 32];
    let mut inlet = Inlet::default();
    let read = poll_fn(|cx| inlet.poll_read(cx, &mut Nosy, &mut buf)).await;
    assert_eq!(read.unwrap(), 1);
    assert_eq!(buf[0], b'x');
}

#[test]
fn listener_settings_use_the_last_number() {
    let mut server = Server::new(App::default());
    server.listener = crate::ListenerId(usize::MAX);
    assert_eq!(server.validate(0), Err(InvalidSetting::NoListener));
    assert_eq!(server.validate(2), Err(InvalidSetting::ListenerNumbers));
    server.validate(1).unwrap();
    assert!(crate::NonZeroDuration::new(Duration::ZERO).is_none());
}

/// A server with a handler that never ends, and no time for the drain. Its events come in this
/// order, and the last only if somebody waits for the end.
#[tokio::test]
async fn a_server_says_that_it_has_drained_once_it_has_ended_everything() {
    use crate::{BodyLimit, Method, Response};
    for dropped in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let (enter, entered) = tokio::sync::oneshot::channel::<()>();
        let enter = std::sync::Mutex::new(Some(enter));
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(move |_| {
                enter.lock().unwrap().take().unwrap().send(()).unwrap();
                std::future::pending::<Response>()
            }),
        );
        let (tx, events) = std::sync::mpsc::sync_channel(16);
        let mut server = Server::new(app).with_events(tx);
        server.admission.drain_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
        let mut serving = Box::pin(server.tcp(listener, async { entered.await.unwrap() }));
        let mut told = Vec::new();
        let forced = |event: &ListenerEvent| {
            matches!(
                event,
                ListenerEvent::Stopping {
                    kind: crate::StopKind::Forced
                }
            )
        };
        let run = async {
            loop {
                let ended = poll_once(serving.as_mut()).await;
                told.extend(events.try_iter());
                if dropped && told.iter().any(forced) {
                    // It has yet to hear of the task that it has aborted.
                    assert!(ended.is_none());
                    break;
                }
                if let Some(ended) = ended {
                    ended.unwrap();
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        straumr_test_support::woken_within(straumr_test_support::patience(), run)
            .await
            .unwrap();
        drop(serving);
        // The task has the channel for as long as it has something to tell.
        let rest = async {
            loop {
                match events.try_recv() {
                    Ok(event) => told.push(event),
                    Err(std::sync::mpsc::TryRecvError::Empty) => tokio::task::yield_now().await,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                }
            }
        };
        straumr_test_support::woken_within(straumr_test_support::patience(), rest)
            .await
            .unwrap();
        let told: Vec<_> = told
            .iter()
            .map(|event| match event {
                ListenerEvent::Listening { .. } => "listening",
                ListenerEvent::Stopping {
                    kind: crate::StopKind::Graceful,
                } => "stopping",
                ListenerEvent::Stopping {
                    kind: crate::StopKind::Forced,
                } => "forced",
                ListenerEvent::Failure {
                    phase: Phase::Handler,
                    cause: crate::FailureCause::Cancelled(Cancelled::DrainExpired),
                    ..
                } => "failure",
                ListenerEvent::Drained { report } if report.survivors() == 1 => "drained",
                other => panic!("{other:?}"),
            })
            .collect();
        let all = ["listening", "stopping", "forced", "failure", "drained"];
        assert_eq!(told, all[..if dropped { 4 } else { 5 }]);
    }
}

/// The future that stops the server may wait for the stop as it is dropped, and the hook of the
/// application may panic. That is no end of a drain.
#[tokio::test]
async fn what_the_application_gave_a_server_is_dropped_in_time() {
    struct Bomb(Arc<std::sync::OnceLock<crate::StopToken>>, Arc<AtomicBool>);
    impl Drop for Bomb {
        fn drop(&mut self) {
            let stopping = self.0.get().is_some_and(crate::StopToken::stopping);
            self.1.store(stopping, Ordering::Relaxed);
            panic!("test drop panic");
        }
    }
    /// Is there once a request has come, unless it only looks on.
    struct Shutdown {
        stops: tokio::sync::mpsc::UnboundedReceiver<crate::StopToken>,
        stop: Option<crate::StopToken>,
        ready: Option<tokio::sync::oneshot::Sender<()>>,
        ends: bool,
        seen: Arc<AtomicBool>,
    }
    impl Future for Shutdown {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.stop.is_none() {
                self.stop = std::task::ready!(self.stops.poll_recv(cx));
                self.ready.take().unwrap().send(()).unwrap();
            }
            if self.ends {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }
    impl Drop for Shutdown {
        fn drop(&mut self) {
            let stopping = self.stop.as_ref().is_some_and(crate::StopToken::stopping);
            self.seen.store(stopping, Ordering::Relaxed);
        }
    }
    use crate::{BodyLimit, FinalStatus, Method, Response};
    for cancelled in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let (tx, stops) = tokio::sync::mpsc::unbounded_channel();
        let (stop, hook_saw) = <(Arc<std::sync::OnceLock<_>>, Arc<AtomicBool>)>::default();
        let told = Arc::clone(&stop);
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(move |req| {
                told.set(req.info().stop.clone()).unwrap();
                tx.send(req.info().stop.clone()).unwrap();
                async { Response::new(FinalStatus::OK) }
            }),
        );
        let seen = Arc::new(AtomicBool::new(false));
        let (ready, is_ready) = tokio::sync::oneshot::channel();
        let shutdown = Shutdown {
            stops,
            stop: None,
            ready: Some(ready),
            ends: !cancelled,
            seen: Arc::clone(&seen),
        };
        let (tx, events) = std::sync::mpsc::sync_channel(16);
        let server = Server::new(app).with_events(tx);
        let bomb = Bomb(stop, Arc::clone(&hook_saw));
        let serving = tokio::spawn(server.tcp_with(listener, shutdown, move |socket, opening| {
            let _bomb = &bomb;
            async { Ok::<_, io::Error>(opening.cleartext(socket)) }
        }));
        straumr_test_support::woken_within(straumr_test_support::patience(), is_ready)
            .await
            .unwrap()
            .unwrap();
        if cancelled {
            serving.abort();
        }
        let ended = straumr_test_support::woken_within(straumr_test_support::patience(), serving);
        assert!(ended.await.unwrap().is_err());
        assert!(seen.load(Ordering::Relaxed) && hook_saw.load(Ordering::Relaxed));
        let told: Vec<_> = events.try_iter().collect();
        let drained = |event: &ListenerEvent| matches!(event, ListenerEvent::Drained { .. });
        assert!(!told.iter().any(drained), "{told:?}");
        let stops = |event: &ListenerEvent| matches!(event, ListenerEvent::Stopping { .. });
        assert!(told.iter().any(stops), "{told:?}");
    }
}

#[tokio::test]
async fn cancellation_before_first_poll_retains_teardown_identity() {
    struct Panics;
    impl Drop for Panics {
        fn drop(&mut self) {
            panic!("teardown")
        }
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let mut tasks = Tasks::default();
    let marker = Panics;
    tasks.spawn(
        Whose {
            info: crate::test_key(73, 4).info(crate::Peer::InProcess),
            ..Whose::default()
        },
        EventSink::new(tx),
        async move {
            let _marker = marker;
            panic!("must not be polled");
        },
    );
    tasks.running.abort_all();
    assert!(tasks.join_next().await);
    assert!(tasks.is_empty());
    assert!(matches!(
        rx.try_recv(),
        Ok(ListenerEvent::TaskPanicked {
            info
        }) if info.id==Some(crate::test_id(73)) && info.listener==crate::ListenerId(4)
    ));
}

/// Whoever runs the server can unwind over its tasks, on the same thread. The requests that ends
/// have failed all the same.
#[test]
fn a_task_that_another_panic_drops_is_told() {
    let (tx, rx) = std::sync::mpsc::sync_channel(2);
    let events = EventSink::new(tx);
    for (phase, told) in [(Phase::Handler, 1), (Phase::Head, 0)] {
        let seat = Seat::alone(
            Tokio::default(),
            crate::test_key(1, 0),
            hand::clock(),
            Arc::default(),
        );
        let cfg = crate::TransportConfig {
            clocks: hand::clocks(),
            ..Default::default()
        };
        let whose = Whose {
            events: events.weak(),
            ..Whose::default()
        };
        let life = Life::task(&cfg, hand::now(), Arc::new(seat), whose);
        life.phase(phase);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = Guard::new(&life);
            panic!("the server's");
        }));
        discard(unwound.unwrap_err());
        let failures = rx
            .try_iter()
            .filter(|event| matches!(event, ListenerEvent::Failure { .. }));
        assert_eq!(failures.count(), told, "{phase:?}");
    }
}

#[test]
fn only_a_provisional_excuse_can_be_revoked() {
    let end = Life::default();
    end.excuse(true);
    end.excuse(false);
    assert!(end.result().is_none());
    end.settle(Some(Cancelled::Forced.into()));
    end.excuse(true);
    end.settle(Some(Cancelled::ConnectionDeadline.into()));
    assert_eq!(
        end.result().unwrap().unwrap_err().cause,
        crate::FailureCause::Cancelled(Cancelled::Forced)
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn local_listener_retirement_leaves_the_runtime_free() {
    for cancelled in [false, true] {
        let scratch = straumr_test_support::Scratch::new("local-owner");
        let path = scratch.path().join("s.sock");
        let local = Local::bind(&path).await.unwrap();
        let retired = local.retired.clone();
        let name = crate::streaming::local::lock_name(&path).unwrap();
        let lock = std::fs::OpenOptions::new().write(true).open(name).unwrap();
        lock.try_lock().unwrap();
        let mut serving = Box::pin(local.serve(Server::new(App::default()), async {}));
        if cancelled {
            drop(serving);
        } else {
            assert!(poll_once(serving.as_mut()).await.is_none());
            drop(lock);
            serving.await.unwrap();
            assert!(!path.exists());
            continue;
        }
        assert!(!retired.is_closed());
        drop(lock);
        assert!(retired.recv().await.is_err());
        assert!(!path.exists());
    }
}

#[cfg(test)]
use crate::web::{App, runtime::Server};

#[test]
fn a_driver_with_no_runtime_can_only_use_a_configured_clock() {
    let mut cfg = Config::default();
    assert!(matches!(
        own_clock(&mut cfg),
        Err(straumr_host::TokioUnavailable::NoRuntime(_))
    ));
    let clock = crate::clock::system();
    cfg.transport.clocks.monotonic = Some(Arc::clone(&clock));
    assert!(Arc::ptr_eq(&own_clock(&mut cfg).unwrap(), &clock));
}

#[cfg(unix)]
#[cfg(panic = "unwind")]
#[test]
fn binding_reports_a_missing_runtime_or_io_driver() {
    let scratch = straumr_test_support::Scratch::new("no-driver");
    let path = scratch.path().join("s.sock");
    let bare = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let missing = futures_lite::future::block_on(Local::bind(&path));
    let disabled = bare.block_on(Local::bind(&path));
    for result in [missing, disabled] {
        let Err(error) = result else {
            panic!("bound without an I/O driver")
        };
        assert!(error.get_ref().is_some_and(
            <dyn std::error::Error + Send + Sync>::is::<straumr_host::TokioUnavailable>
        ));
    }
}
