use super::*;
use std::{
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};
use straumr_base::time::Timeout;
use straumr_dial::{Clock, Sleep};
use straumr_test_support::{HandClock, watched, when_woken, woken_within};
use straumr_ws::Keepalive;

/// The time there is to dial, on a clock that is moved once the dial waits.
const DIAL_TIME: Duration = Duration::from_secs(1);

/// Never finishes, like a lookup that hangs. Its time passes meanwhile.
struct Stuck(Arc<HandClock>);
impl Connector for Stuck {
    fn connect(&self, _: Target) -> Connect<'_> {
        let clock = Arc::clone(&self.0);
        Box::pin(std::future::poll_fn(move |_| {
            clock.advance(DIAL_TIME);
            Poll::Pending
        }))
    }
}

/// Takes a request, or the first of a TLS handshake, and lets the time pass
/// instead of answering. The client does not wait for that before it has said all.
fn silent_while(clock: &Arc<HandClock>) -> Server {
    let clock = Arc::clone(clock);
    serve(move |mut s| {
        // However long either takes: only the clock counts.
        s.set_read_timeout(Timeout::Off);
        let mut start = [0; 5];
        s.read_exact(&mut start).unwrap();
        if start[0] == 22 {
            let length = u16::from_be_bytes([start[3], start[4]]);
            s.read_exact(&mut vec![0; length.into()]).unwrap();
        } else {
            read_head(&mut s);
        }
        // It stays until the client goes.
        clock.advance(DIAL_TIME);
        until_disconnect(io::copy(&mut s, &mut io::sink()));
    })
}

#[test]
fn test_deadline_at_each_stage() {
    let clock = HandClock::new();
    let silent = silent_while(&clock);
    let (proxy, _) = proxy();
    let (_, policy) = identity(&[]);
    let short = |d: Dialer| {
        d.with_timeout(Timeout::After(DIAL_TIME))
            .with_clock(clock.handle())
    };
    let local = format!("ws://{silent}/");
    let secure = format!("wss://{silent}/");
    for (url, dialer, stage) in [
        (&local, Dialer::new(), Stage::Upgrade),
        // Roots of the test's own, so that no host without a root bundle fails
        // the dial before the handshake waits.
        (
            &secure,
            Dialer::new().with_connector(Arc::new(straumr_dial::Direct(policy.clone()))),
            Stage::Transport(straumr_dial::ConnectorStage::Tls),
        ),
        (
            &local,
            Dialer::new().with_connector(Arc::new(Stuck(Arc::clone(&clock)))),
            Stage::Transport(straumr_dial::ConnectorStage::Connector),
        ),
        // The proxy never answers the CONNECT.
        (
            &local,
            through(silent.address(), policy.clone()),
            Stage::Transport(straumr_dial::ConnectorStage::Connector),
        ),
        // The tunnel is there and the server behind it says nothing.
        (
            &secure,
            through(proxy.address(), policy.clone()),
            Stage::Transport(straumr_dial::ConnectorStage::Tls),
        ),
        (&local, through(proxy.address(), policy), Stage::Upgrade),
    ] {
        fails(url, &request(), &short(dialer), |e| {
            assert_eq!(
                std::error::Error::source(e).is_none(),
                stage == Stage::Upgrade
            );
            assert_eq!(e.timeout_stage(), Some(stage), "{url} {stage:?} {e:?}");
        });
    }
    // No time at all: the first thing that has to wait is what ran out.
    let none = Dialer::new().with_timeout(Timeout::After(Duration::ZERO));
    fails("ws://localhost:9/", &request(), &none, |e| {
        assert!(
            e.timeout_stage() == Some(Stage::Transport(straumr_dial::ConnectorStage::Resolve)),
            "{e:?}"
        );
    });
}

#[test]
fn test_timeouts_can_be_off_or_huge() {
    for timeout in [
        Timeout::Off,
        Timeout::After(Duration::MAX - Duration::from_nanos(1)),
    ] {
        // Exercise the drivers' own timers too, including their handling of overflow.
        for clock in [Some(HandClock::new()), None] {
            watched(patience(), move || echo_with_timeout(timeout, clock));
        }
    }
}

fn echo_with_timeout(timeout: Timeout, clock: Option<Arc<HandClock>>) {
    let mut dialer = Dialer::new().with_timeout(timeout);
    if let Some(clock) = &clock {
        dialer = dialer.with_clock(clock.handle());
    }
    let server = serve(move |s| {
        // The upgrade polls its alarm before writing the request. Leave the
        // request for echo and look while the upgrade still needs our reply.
        assert_eq!(s.peek(&mut [0]).unwrap(), 1);
        if let Some(clock) = &clock {
            if timeout == Timeout::Off {
                assert!(clock.pending().is_empty());
            } else {
                assert!(
                    clock.waiting(straumr_test_support::Wait::One(
                        straumr_base::time::MAX_WAIT
                    )),
                    "{:?}",
                    clock.pending()
                );
            }
        }
        echo(s);
    });
    let url = format!("ws://{server}/ws?v=1");
    works_tokio(&url, &dialer);
    let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
    ws.get_mut().set_read_timeout(timeout);
    ws.get_mut().set_write_timeout(timeout);
    assert_eq!(ws.read().unwrap(), Message::text("/ws?v=1"));
    ws.send_text("hi").unwrap();
    assert_eq!(ws.read().unwrap(), Message::text("hi"));
    ws.finish().unwrap();
    ws.into_inner()
        .shutdown(straumr_host::stream::Confirmation::Wait)
        .unwrap();
}

/// Stands still until told to leap, and then jumps to whatever is waited for.
struct Leap {
    now: straumr_base::time::TimeSource<Mutex<Instant>>,
    leaping: AtomicBool,
}

// own clock: it stands still for the dial and leaps after it.
impl Clock for Leap {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.now.base()
    }
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        if !self.leaping.load(Ordering::SeqCst) {
            return Box::pin(std::future::pending());
        }
        *self.now.lock().unwrap() = at;
        Box::pin(std::future::ready(()))
    }
}

/// An hour of silence passes at once, in both drivers.
#[test]
fn test_the_clock_of_the_dialer_runs_the_open_connection() {
    const HOUR: Duration = Duration::from_secs(3600);
    let server = serve(|s| {
        // An idle timeout can send a Close or just drop the transport.
        match greet(s.into_timed()).read() {
            Ok(message) => assert!(message.is_close()),
            Err(Error::Protocol(WsError::UnexpectedEof)) => {}
            other => panic!("unexpected end after idle timeout: {other:?}"),
        }
    });
    let url = format!("ws://{server}/ws?v=1");
    let request = request().with_connection(
        straumr_ws::ConnectionOptions::new()
            .with_keepalive(Keepalive::new().with_idle_timeout(HOUR)),
    );
    let begun = Instant::now();

    let clock = Arc::new(Leap {
        now: straumr_base::time::TimeSource::new(Mutex::new(Instant::now())),
        leaping: AtomicBool::new(false),
    });
    let dialer = Dialer::new().with_clock(Arc::<Leap>::clone(&clock));
    let (mut ws, _) = blocking::dial(&url, &request, &dialer).unwrap();
    assert_eq!(ws.read().unwrap(), Message::text("/ws?v=1"));
    clock.leaping.store(true, Ordering::SeqCst);
    // The stream's timeouts and the keepalive are on the same clock.
    ws.get_mut().set_read_timeout(Timeout::After(HOUR / 3));
    let received = clock.now();
    for _ in 0..2 {
        assert!(ws.read().unwrap_err().is_timeout());
    }
    let e = ws.read().unwrap_err();
    // The engine counts in whole milliseconds, and may be one ahead.
    let took = clock.now() - received;
    assert!(
        took <= HOUR && took + Duration::from_millis(1) > HOUR,
        "{took:?}"
    );
    assert!(
        matches!(e, Error::Protocol(WsError::IdleTimeout)),
        "blocking {e:?}"
    );

    runtime().block_on(async {
        let clock = HandClock::new();
        let dialer = Dialer::new().with_clock(clock.handle());
        let (mut ws, _) = ws::dial(&url, &request, &dialer).await.unwrap();
        let first = ws.recv().await.transpose().unwrap();
        assert_eq!(first, Some(Message::text("/ws?v=1")));
        // It waits, and the end of its time has to wake it.
        let mut receive = when_woken(ws.recv());
        let polled = std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut receive).poll(cx)));
        assert!(polled.await.is_pending());
        let [end] = clock.pending()[..] else {
            panic!("{:?}", clock.pending());
        };
        let left = (end - clock.time()).unwrap();
        // As above, in whole milliseconds.
        assert!(
            left <= HOUR && left + Duration::from_millis(1) > HOUR,
            "{left:?}"
        );
        clock.advance(left);
        let end = woken_within(patience(), receive).await;
        let end = end.expect("the end of the time woke nobody");
        assert!(
            matches!(end, Some(Err(Error::Protocol(WsError::IdleTimeout)))),
            "tokio {end:?}"
        );
    });
    assert!(begun.elapsed() < HOUR);
}

/// The `101` is read in a poll that begins in time and ends too late.
#[test]
fn test_an_upgrade_that_ends_too_late_is_a_timeout() {
    struct Jump(Arc<Leap>);
    impl Connector for Jump {
        fn connect(&self, target: Target) -> Connect<'_> {
            let clock = Arc::clone(&self.0);
            Box::pin(async move {
                let transport = straumr_dial::Tcp.connect(target).await?;
                Ok(transport.wrap(|io| Late(io, clock)))
            })
        }
    }
    struct Late(Box<dyn straumr_dial::Duplex>, Arc<Leap>);
    impl futures_lite::io::AsyncRead for Late {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let read = Pin::new(&mut self.0).poll_read(cx, buf);
            if read.is_ready() {
                *self.1.now.lock().unwrap() += DIAL_TIME;
            }
            read
        }
    }
    impl futures_lite::io::AsyncWrite for Late {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_close(cx)
        }
    }
    let clock = Arc::new(Leap {
        now: straumr_base::time::TimeSource::new(Mutex::new(Instant::now())),
        leaping: AtomicBool::new(false),
    });
    let dialer = Dialer::new()
        .with_connector(Arc::new(Jump(Arc::clone(&clock))))
        .with_timeout(Timeout::After(DIAL_TIME))
        .with_clock(clock);
    // The client abandons the connection as soon as it reads the upgrade.
    let server = serve(|s| {
        let policy = AcceptPolicy::new().with_protocols(&["jmap"]).unwrap();
        let (mut ws, _) = blocking::accept_with(s.into_timed(), &policy).unwrap();
        assert!(matches!(
            ws.read(),
            Err(Error::Protocol(WsError::UnexpectedEof))
        ));
    });
    fails(&format!("ws://{server}/"), &request(), &dialer, |e| {
        assert!(e.timeout_stage() == Some(Stage::Upgrade), "{e:?}");
    });
}

/// A direct route. The time to dial passes once it waits for the connection.
#[cfg(target_os = "linux")]
struct Unanswered(Arc<HandClock>);
#[cfg(target_os = "linux")]
impl Connector for Unanswered {
    /// As the one below says it: the stage is that connector's own.
    fn connect(&self, target: Target) -> Connect<'_> {
        let mut dial = straumr_dial::Tcp.connect(target);
        Box::pin(std::future::poll_fn(move |cx| {
            let dialled = dial.as_mut().poll(cx);
            if dialled.is_pending() {
                self.0.advance(DIAL_TIME);
            }
            dialled
        }))
    }
}

/// A listener whose queue is full leaves the next SYN unanswered.
#[cfg(target_os = "linux")]
#[test]
fn test_deadline_while_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut held = Vec::new();
    // On loopback a connection that is answered is there at once.
    let full = loop {
        match TcpStream::connect_timeout(&addr, SHORT) {
            Ok(s) => held.push(s),
            Err(e) => break e,
        }
    };
    assert_eq!(full.kind(), io::ErrorKind::TimedOut);
    let clock = HandClock::new();
    let dialer = Dialer::new()
        .with_connector(Arc::new(Unanswered(Arc::clone(&clock))))
        .with_timeout(Timeout::After(DIAL_TIME))
        .with_clock(clock.handle());
    fails(&format!("ws://{addr}/"), &request(), &dialer, |e| {
        assert!(
            e.timeout_stage() == Some(Stage::Transport(straumr_dial::ConnectorStage::Dial)),
            "{e:?}"
        );
    });
    drop((held, listener));
}
