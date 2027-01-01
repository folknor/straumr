//! What the peer hears of a dial that is given up once its connection is there.

use std::{
    io::{self, Read, Write},
    net::TcpListener,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::Duration,
};

use futures_lite::io::{AsyncRead, AsyncWrite};
use straumr_dial::{
    Connect, Cutoff, Duplex, ForwardProxy, ForwardRequest, HttpProtocol, OriginHost, Target,
    Transport,
};
use straumr_dial::{Connector, Direct, TlsPolicy};
use straumr_proxy::{HttpConnector, Proxy, ProxyConnector, Resolver, Route};
use straumr_test_support::{HandClock, Peer, patience, read_head};
use straumr_test_tls::ServerCertificate;
use straumr_tls::{
    TlsStream,
    tls::{Connection, ProtocolVersion, ServerConfig, ServerPolicy},
};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, DialError, Dialer, ServerHandshake, blocking, tokio as ws,
};

const DIAL_TIME: Duration = Duration::from_secs(10);
const REFUSAL: &[u8] = b"HTTP/1.1 401 No\r\nContent-Length: 0\r\n\r\n";
const WRONG: &[u8] = b"HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\
    Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n";

fn identity(version: ProtocolVersion) -> (ServerConfig, TlsPolicy) {
    let own = ServerCertificate::loopback(&["localhost"]);
    let config = ServerConfig::builder(ServerPolicy::public().versions(&[version]), own.identity());
    (config.build().unwrap(), TlsPolicy::with_trust(own.trust()))
}

/// Reads to the end. Whether that was announced.
fn announced<S: Read + Write>(tls: &mut TlsStream<S>) -> bool {
    let rest = tls.read_to_end(&mut Vec::new());
    let announced = tls.connection().received_close_notify();
    assert_eq!(rest.is_ok(), announced, "{rest:?}");
    announced
}

/// The server hands a connection over with a route that no WebSocket can take.
struct Misled(Direct);
impl Connector for Misled {
    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let transport = self.0.connect(target).await?;
            let transport = Transport::origin(transport.into_parts().io, HttpProtocol::Http2);
            Ok(transport)
        })
    }
}

/// The time runs out once the client waits for the answer. The server cannot do that: it can have
/// the request before the client knows that all of it is out.
struct Impatient(Direct, Arc<HandClock>);
impl Connector for Impatient {
    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let transport = self.0.connect(target).await?;
            let transport = transport.wrap(|io| Waits(io, Arc::clone(&self.1)));
            Ok(transport)
        })
    }
}
struct Waits(Box<dyn Duplex>, Arc<HandClock>);
impl AsyncRead for Waits {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let read = Pin::new(&mut self.0).poll_read(cx, buf);
        if read.is_pending() {
            self.1.advance(DIAL_TIME);
        }
        read
    }
}
impl AsyncWrite for Waits {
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Refused,
    Malformed,
    /// The connector says that it speaks HTTP/2.
    Misled,
    TimeIsUp,
    /// The future is dropped.
    Dropped,
}

#[test]
fn a_server_over_tls_hears_that_the_end_is_meant() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    // Over TLS 1.3 a server sends tickets behind the handshake. Whoever goes without having read
    // them leaves input in the socket, and the reset for that can overtake the goodbye. So the
    // ends without an answer are tried without tickets.
    for (version, end) in [
        (TLSv1_2, End::Refused),
        (TLSv1_3, End::Refused),
        (TLSv1_2, End::Malformed),
        (TLSv1_3, End::Malformed),
        (TLSv1_2, End::Misled),
        (TLSv1_2, End::TimeIsUp),
        (TLSv1_2, End::Dropped),
    ] {
        for on_tokio in [false, true] {
            if end == End::Dropped && !on_tokio {
                continue;
            }
            let case = format!("{version:?} {end:?} {on_tokio}");
            let (server, policy) = identity(version);
            let clock = HandClock::new();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let (asked, waits) = tokio::sync::oneshot::channel();
            let peer = thread::spawn(move || {
                let socket = Peer::accept(&listener, patience());
                let mut tls = TlsStream::new(socket, Connection::server(&server)).unwrap();
                if end != End::Misled {
                    read_head(&mut tls);
                }
                match end {
                    End::Refused => tls.write_all(REFUSAL).unwrap(),
                    End::Malformed => tls.write_all(WRONG).unwrap(),
                    End::Dropped => asked.send(()).unwrap(),
                    End::Misled | End::TimeIsUp => {}
                }
                announced(&mut tls)
            });
            let direct = Direct(policy);
            let connector: Arc<dyn Connector> = match end {
                End::Misled => Arc::new(Misled(direct)),
                End::TimeIsUp => Arc::new(Impatient(direct, Arc::clone(&clock))),
                _ => Arc::new(direct),
            };
            let dialer = Dialer::new()
                .with_connector(connector)
                .with_timeout(straumr_base::time::Timeout::After(DIAL_TIME))
                .with_clock(clock.handle());
            let url = format!("wss://localhost:{port}/");
            let request = ClientHandshake::template();
            let failure = if on_tokio {
                runtime().block_on(async {
                    tokio::select! {
                        biased;
                        Ok(()) = waits => None,
                        dialled = ws::dial(&url, &request, &dialer) => dialled.err(),
                    }
                })
            } else {
                blocking::dial(&url, &request, &dialer).err()
            };
            let expected = matches!(
                (end, failure.as_ref().map(|e| &e.reason)),
                (End::Refused, Some(DialError::Refused(_)))
                    | (End::Malformed, Some(DialError::Response(_)))
                    | (End::Misled, Some(DialError::Connector(_)))
                    | (
                        End::TimeIsUp,
                        Some(DialError::UpgradeTimeout | DialError::ConnectorTimeout(_))
                    )
                    | (End::Dropped, None)
            );
            assert!(expected, "{case}: {failure:?}");
            assert!(
                straumr_test_support::joined("the peer", patience(), peer),
                "{case}: cut off"
            );
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The server and the proxy on the way to it, each with TLS of its own.
#[test]
fn both_ends_of_a_tunnel_hear_that_the_end_is_meant() {
    let (server, policy) = identity(ProtocolVersion::TLSv1_3);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let peer = thread::spawn(move || {
        [(); 2].map(|()| {
            let socket = Peer::accept(&listener, patience());
            let mut outer = TlsStream::new(socket, Connection::server(&server)).unwrap();
            read_head(&mut outer);
            outer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            let mut inner = TlsStream::new(&mut outer, Connection::server(&server)).unwrap();
            read_head(&mut inner);
            inner.write_all(REFUSAL).unwrap();
            let told = announced(&mut inner);
            (told, announced(&mut outer))
        })
    });
    let route = Route::Proxy(Proxy::parse(&proxy).unwrap());
    let routes = ProxyConnector::new(Resolver::routes(vec![route]))
        .with_proxy_tls(policy.clone())
        .with_origin_tls(policy);
    let dialer = Dialer::new().with_connector(Arc::new(HttpConnector::new(routes)));
    let (url, request) = ("wss://localhost:9/", ClientHandshake::template());
    let failure = blocking::dial(url, &request, &dialer).unwrap_err();
    assert!(
        matches!(failure.reason, DialError::Refused(_)),
        "{failure:?}"
    );
    let failure = runtime().block_on(ws::dial(url, &request, &dialer));
    let failure = failure.unwrap_err();
    assert!(
        matches!(failure.reason, DialError::Refused(_)),
        "{failure:?}"
    );
    assert_eq!(
        straumr_test_support::joined("the peer", patience(), peer),
        [(true, true); 2]
    );
}

/// What a stream does with the request and what follows it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Then {
    /// It takes the request, and nothing comes back.
    Silent,
    /// The same after an interrupted read, write and flush.
    Interrupts,
    /// It takes a part of the request and then nothing.
    Stalls,
    /// It does not get the request out.
    Holds,
    Refuses,
    /// It does not take the request, but there is a refusal.
    BreaksAndRefuses,
    BreaksInFlush,
    /// It takes the request, and finds out in a read that nothing more goes out.
    Loses,
    /// The same with a refusal in that read.
    LosesAndRefuses,
    BreaksInRead,
    Overreports,
    OverreportsRead,
    OverreportsAfterUpgrade,
    /// The peer was first.
    Ends,
    Opens,
    /// The time runs out in the poll that reads the `101`.
    OpensLate,
}

/// How a stream takes its close.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Closing {
    Done,
    Pends,
    Panics,
}

/// What became of the stream and of its route, in turn.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Event {
    Close,
    StreamGone,
    RouteGone,
}

#[derive(Default)]
struct Seen {
    events: Mutex<Vec<Event>>,
    /// Of whoever waited for the stream, also while it was not open yet. A close wakes them, as
    /// that of a TLS driver does.
    readers: Mutex<Vec<Waker>>,
}
impl Seen {
    fn note(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
    fn waits(&self, cx: &Context<'_>) {
        self.readers.lock().unwrap().push(cx.waker().clone());
    }
}

struct Line {
    then: Then,
    /// The time for an answer passes in the read that finds none.
    impatient: bool,
    closing: Closing,
    head: Vec<u8>,
    reply: Vec<u8>,
    interrupted: [bool; 3],
    clock: Arc<HandClock>,
    seen: Arc<Seen>,
}
impl Line {
    fn interrupts(&mut self, call: usize) -> bool {
        self.then == Then::Interrupts && !std::mem::replace(&mut self.interrupted[call], true)
    }
}
impl AsyncRead for Line {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.interrupts(0) {
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        if matches!(self.then, Then::Loses | Then::LosesAndRefuses) {
            straumr_host::stream::say_loss(|| io::ErrorKind::BrokenPipe.into());
        }
        match self.then {
            Then::Refuses | Then::BreaksAndRefuses | Then::LosesAndRefuses => {
                self.reply = REFUSAL.to_vec();
            }
            Then::BreaksInRead => return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            Then::Ends => return Poll::Ready(Ok(0)),
            Then::Overreports | Then::OverreportsRead => {
                return Poll::Ready(Ok(buf.len() + 1));
            }
            Then::Opens | Then::OpensLate | Then::OverreportsAfterUpgrade => {
                if self.then == Then::OverreportsAfterUpgrade {
                    self.then = Then::Overreports;
                }
                let (request, _) = ServerHandshake::from_head(&self.head).unwrap().unwrap();
                let accepted = AcceptPolicy::new().check(&request).unwrap();
                accepted.write_response(&mut self.reply);
                if self.then == Then::OpensLate {
                    self.clock.slip(DIAL_TIME);
                }
            }
            _ => {
                self.seen.waits(cx);
                if self.then == Then::BreaksInFlush || self.then == Then::Loses && self.impatient {
                    // Nothing comes in the time that is left for an answer.
                    self.clock.advance(straumr_host::stream::LAST_ANSWER_TIME);
                }
                return Poll::Pending;
            }
        }
        buf[..self.reply.len()].copy_from_slice(&self.reply);
        Poll::Ready(Ok(self.reply.len()))
    }
}
impl AsyncWrite for Line {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.interrupts(1) {
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        let mut n = buf.len();
        match self.then {
            Then::Overreports => return Poll::Ready(Ok(n + 1)),
            Then::Stalls if !self.head.is_empty() => return Poll::Pending,
            Then::Stalls => n /= 2,
            Then::BreaksAndRefuses => {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            _ => {}
        }
        self.head.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.interrupts(2) {
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        match self.then {
            Then::Holds => Poll::Pending,
            Then::BreaksInFlush => Poll::Ready(Err(io::ErrorKind::PermissionDenied.into())),
            _ => Poll::Ready(Ok(())),
        }
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.seen.note(Event::Close);
        cx.waker().wake_by_ref();
        for waker in self.seen.readers.lock().unwrap().drain(..) {
            waker.wake();
        }
        match self.closing {
            Closing::Done => Poll::Ready(Ok(())),
            Closing::Pends => Poll::Pending,
            Closing::Panics => panic!("a stream that panics"),
        }
    }
}
impl Drop for Line {
    fn drop(&mut self) {
        self.seen.note(Event::StreamGone);
        assert_ne!(self.closing, Closing::Panics, "and panics again");
    }
}

struct Turn(Arc<Seen>);
impl ForwardProxy for Turn {
    fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
        unreachable!("nobody forwards a WebSocket")
    }
}
impl Drop for Turn {
    fn drop(&mut self) {
        self.0.note(Event::RouteGone);
    }
}

/// Waits once before it hands over the stream, and leaves a waker of that wait behind in it.
struct Lines {
    then: Then,
    impatient: bool,
    closing: Closing,
    forwards: bool,
    clock: Arc<HandClock>,
    seen: Arc<Seen>,
}
impl Connector for Lines {
    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let mut waited = false;
            std::future::poll_fn(|cx| {
                if std::mem::replace(&mut waited, true) {
                    return Poll::Ready(());
                }
                self.seen.waits(cx);
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await;
            let line = Line {
                then: self.then,
                impatient: self.impatient,
                closing: self.closing,
                head: Vec::new(),
                reply: Vec::new(),
                interrupted: [false; 3],
                clock: Arc::clone(&self.clock),
                seen: Arc::clone(&self.seen),
            };
            let mut transport = Transport::origin(line, target.preferred_protocol);
            if self.forwards {
                transport = Transport::forward(
                    transport.into_parts().io,
                    Box::new(Turn(Arc::clone(&self.seen))),
                    straumr_dial::Hop::Plain,
                );
            }
            Ok(transport)
        })
    }
}

struct Woken(AtomicBool);
impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, SeqCst);
    }
}

struct Given {
    dialer: Dialer,
    clock: Arc<HandClock>,
    seen: Arc<Seen>,
}
fn given(then: Then, closing: Closing, forwards: bool) -> Given {
    given_as(then, closing, forwards, false)
}
fn given_as(then: Then, closing: Closing, forwards: bool, impatient: bool) -> Given {
    let (clock, seen) = (HandClock::new(), Arc::<Seen>::default());
    let lines = Lines {
        then,
        impatient,
        closing,
        forwards,
        clock: Arc::clone(&clock),
        seen: Arc::clone(&seen),
    };
    let dialer = Dialer::new()
        .with_connector(Arc::new(lines))
        .with_timeout(straumr_base::time::Timeout::After(DIAL_TIME))
        .with_clock(clock.handle());
    Given {
        dialer,
        clock,
        seen,
    }
}

const URL: &str = "ws://a.example/";

/// Nobody waits for the peer. The task is not woken by the drop of its own future: its executor
/// may be in the middle of that. There is no runtime here, as there may be none at a drop.
#[test]
fn whoever_waits_in_vain_tries_once_to_close_and_wakes_nobody() {
    use Event::{Close, StreamGone};
    for (then, closing, events) in [
        (Then::Silent, Closing::Done, &[Close, StreamGone][..]),
        (Then::Silent, Closing::Pends, &[Close, StreamGone]),
        (Then::Silent, Closing::Panics, &[Close, StreamGone]),
        (Then::Interrupts, Closing::Done, &[Close, StreamGone]),
        // A close could send the rest of the request.
        (Then::Stalls, Closing::Done, &[StreamGone]),
        (Then::Holds, Closing::Done, &[StreamGone]),
        // It waits for an answer that its caller gives up.
        (Then::Loses, Closing::Done, &[StreamGone]),
    ] {
        for time_is_up in [false, true] {
            let case = format!("{then:?} {closing:?} {time_is_up}");
            let given = given(then, closing, false);
            let request = ClientHandshake::template();
            let mut dial = Box::pin(ws::dial(URL, &request, &given.dialer));
            let woken = Arc::new(Woken(AtomicBool::new(true)));
            let waker = Waker::from(Arc::clone(&woken));
            let mut cx = Context::from_waker(&waker);
            while woken.0.swap(false, SeqCst) {
                assert!(dial.as_mut().poll(&mut cx).is_pending(), "{case}");
            }
            assert!(given.seen.events.lock().unwrap().is_empty(), "{case}");
            if time_is_up {
                given.clock.advance(DIAL_TIME);
                assert!(woken.0.load(SeqCst), "{case}: asleep");
                let Poll::Ready(done) = dial.as_mut().poll(&mut cx) else {
                    panic!("{case}: it waits");
                };
                let late = matches!(
                    done.map_err(|e| e.reason),
                    Err(DialError::UpgradeTimeout | DialError::ConnectorTimeout(_))
                );
                assert!(late, "{case}");
            } else {
                drop(dial);
                assert!(!woken.0.load(SeqCst), "{case}: woken");
            }
            assert_eq!(*given.seen.events.lock().unwrap(), events, "{case}");
        }
    }
}

#[test]
fn a_dial_that_fails_closes_only_a_stream_that_works() {
    use Event::{Close, StreamGone};
    type Expected = fn(&DialError) -> bool;
    let refused: Expected = |e| matches!(e, DialError::Refused(_));
    let broken: Expected = |e| matches!(e, DialError::Io(_, _));
    let late: Expected = |e| {
        matches!(
            e,
            DialError::UpgradeTimeout | DialError::ConnectorTimeout(_)
        )
    };
    for (then, closing, expected, events) in [
        (
            Then::Refuses,
            Closing::Done,
            refused,
            &[Close, StreamGone][..],
        ),
        (Then::Refuses, Closing::Pends, refused, &[Close, StreamGone]),
        // The refusal is what the caller hears all the same.
        (
            Then::Refuses,
            Closing::Panics,
            refused,
            &[Close, StreamGone],
        ),
        (Then::Ends, Closing::Done, broken, &[Close, StreamGone]),
        (Then::OpensLate, Closing::Done, late, &[Close, StreamGone]),
        (
            Then::BreaksAndRefuses,
            Closing::Done,
            refused,
            &[StreamGone],
        ),
        (Then::BreaksInFlush, Closing::Done, broken, &[StreamGone]),
        (Then::Loses, Closing::Done, broken, &[StreamGone]),
        (Then::LosesAndRefuses, Closing::Done, refused, &[StreamGone]),
        (Then::BreaksInRead, Closing::Done, broken, &[StreamGone]),
        (Then::Overreports, Closing::Done, broken, &[StreamGone]),
        (Then::OverreportsRead, Closing::Done, broken, &[StreamGone]),
    ] {
        for on_tokio in [false, true] {
            let case = format!("{then:?} {closing:?} {on_tokio}");
            let given = given_as(then, closing, false, true);
            let request = ClientHandshake::template();
            let failure = if on_tokio {
                let dial = ws::dial(URL, &request, &given.dialer);
                runtime().block_on(dial).map(drop)
            } else {
                blocking::dial(URL, &request, &given.dialer).map(drop)
            };
            let failure = failure.unwrap_err();
            assert!(expected(&failure.reason), "{case}: {failure:?}");
            assert_eq!(*given.seen.events.lock().unwrap(), events, "{case}");
        }
    }
}

#[test]
fn a_dialled_stream_rejects_impossible_byte_counts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let request = ClientHandshake::template();
    let given = given(Then::OverreportsAfterUpgrade, Closing::Done, false);
    let invalid = |result: io::Result<usize>| {
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let count = error
            .get_ref()
            .unwrap()
            .downcast_ref::<straumr_base::BadCount>()
            .unwrap();
        assert_eq!(count.offered, 1);
        assert!(count.reported > count.offered);
    };
    let (socket, _) = blocking::dial(URL, &request, &given.dialer).unwrap();
    let mut stream = socket.into_inner();
    invalid(stream.read(&mut [0]));
    invalid(stream.write(b"x"));

    runtime().block_on(async {
        let (socket, _) = ws::dial(URL, &request, &given.dialer).await.unwrap();
        let mut stream = socket.into_inner();
        invalid(stream.read(&mut [0]).await);
        invalid(stream.write(b"x").await);
    });
}

/// Another connection can try the same password once the route is gone.
#[test]
fn the_route_goes_after_the_stream() {
    use Event::{Close, RouteGone, StreamGone};
    let given = given(Then::Silent, Closing::Done, true);
    let failure = blocking::dial(URL, &ClientHandshake::template(), &given.dialer).unwrap_err();
    assert!(
        matches!(failure.reason, DialError::Connector(_)),
        "{failure:?}"
    );
    let events = given.seen.events.lock().unwrap();
    assert_eq!(*events, [Close, StreamGone, RouteGone]);
}

#[test]
fn the_end_of_an_open_connection_is_its_users_business() {
    let request = ClientHandshake::template();
    let given = given(Then::Opens, Closing::Done, false);
    let (socket, _) = blocking::dial(URL, &request, &given.dialer).unwrap();
    assert!(given.seen.events.lock().unwrap().is_empty());
    drop(socket);
    let dialled = runtime().block_on(ws::dial(URL, &request, &given.dialer));
    drop(dialled.unwrap());
    let events = given.seen.events.lock().unwrap();
    assert_eq!(*events, [Event::StreamGone; 2]);
}

#[test]
fn a_supplied_stream_rejects_impossible_byte_counts() {
    struct Excess;
    impl straumr_host::stream::BoundedIo for Excess {
        fn bounded(&self) -> bool {
            false
        }
    }
    impl Read for Excess {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Ok(buf.len() + 1)
        }
    }
    impl Write for Excess {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len() + 1)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let socket =
        || blocking::WebSocket::from_upgraded(Excess, &[], straumr_ws::Connection::server());
    for error in [
        socket().read().unwrap_err(),
        socket().send_text("x").unwrap_err(),
    ] {
        assert!(
            matches!(error, straumr_ws::Error::Io(ref cause) if cause.kind() == io::ErrorKind::InvalidInput)
        );
    }
}
