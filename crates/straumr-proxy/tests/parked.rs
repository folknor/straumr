//! Callers that stop polling a connection, and what becomes of the others who use the same
//! login. Nobody has a socket here, and only what was woken is polled.
#![cfg(feature = "http-connector")]
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use straumr_dial::{
    Connector, Cutoff, Driver, ErrorKind, HttpProtocol, OriginHost, Transport, TransportRoute,
};
use straumr_proxy::{
    ConnectError, Dial, Dialling, Found, HttpConnector, Looking, Lookup, Network, NetworkStream,
    Proxy, ProxyConnector, Resolver, Route, RouteError as Error, RouteStep, Target, Tunnel,
};
use straumr_test_support::HandClock;

const OPEN: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
const REFUSED: &[u8] = b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=p\r\n\
    Content-Length: 0\r\n\r\n";
const CONNECT_TIME: Duration = Duration::from_secs(10);
const SECOND: Duration = Duration::from_secs(1);

/// Closed until the test opens it, for good.
#[derive(Default)]
struct Gate(Mutex<(bool, Vec<Waker>)>);
impl Gate {
    fn open(&self) {
        let mut gate = self.0.lock().unwrap();
        gate.0 = true;
        let waiting = std::mem::take(&mut gate.1);
        drop(gate);
        waiting.into_iter().for_each(Waker::wake);
    }
    fn poll(&self, cx: &Context<'_>) -> Poll<()> {
        let mut gate = self.0.lock().unwrap();
        if gate.0 {
            return Poll::Ready(());
        }
        gate.1.push(cx.waker().clone());
        Poll::Pending
    }
}

/// The proxy and the way to it.
struct Proxied {
    clock: Arc<HandClock>,
    /// A connection is there.
    there: Gate,
    /// The proxy answers what it was asked.
    answers: Gate,
    reply: &'static [u8],
    dials: AtomicUsize,
    /// Heads with the password in them.
    passwords: AtomicUsize,
    /// Run as a connection is made.
    meanwhile: Box<dyn Fn() + Send + Sync>,
}
struct Line {
    of: Arc<Proxied>,
    heard: Vec<u8>,
    reply: &'static [u8],
}
impl AsyncRead for Line {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.of.answers.poll(cx));
        assert!(self.heard.ends_with(b"\r\n\r\n"));
        Poll::Ready(io::Read::read(&mut self.reply, buf))
    }
}
impl AsyncWrite for Line {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.heard.extend_from_slice(buf);
        let head = String::from_utf8_lossy(&self.heard);
        if head.ends_with("\r\n\r\n") && head.to_lowercase().contains("proxy-authorization: ") {
            self.of.passwords.fetch_add(1, SeqCst);
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
struct Way(Arc<Proxied>);
impl Network for Way {
    fn lookup(&self, _: Lookup) -> Looking {
        Looking::local(async { Ok(Found::ByName) })
    }
    fn connect(&self, ask: Dial) -> Dialling {
        let of = Arc::clone(&self.0);
        of.dials.fetch_add(1, SeqCst);
        ask.clone()
            .trying(straumr_dial::socket::Coverage::All, async move {
                std::future::poll_fn(|cx| of.there.poll(cx)).await;
                (of.meanwhile)();
                let reply = of.reply;
                Ok(NetworkStream::new(Line {
                    of,
                    heard: Vec::new(),
                    reply,
                }))
            })
    }
}
impl Proxied {
    fn new(reply: &'static [u8]) -> Arc<Self> {
        Self::with(reply, || {})
    }
    fn with(reply: &'static [u8], meanwhile: impl Fn() + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            clock: HandClock::new(),
            there: Gate::default(),
            answers: Gate::default(),
            reply,
            dials: AtomicUsize::new(0),
            passwords: AtomicUsize::new(0),
            meanwhile: Box::new(meanwhile),
        })
    }
    fn connector(self: &Arc<Self>) -> ProxyConnector {
        let route = Route::Proxy(Proxy::parse("http://u:p@p.test").unwrap());
        ProxyConnector::new_with_clock(Resolver::routes(vec![route]), self.clock.handle())
            .with_timeout(straumr_base::time::Timeout::After(CONNECT_TIME))
            .with_network(Arc::new(Way(Arc::clone(self))))
    }
    fn asked(&self) -> (usize, usize) {
        (self.dials.load(SeqCst), self.passwords.load(SeqCst))
    }
}

struct Woken(AtomicUsize);
impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
}
/// A future on a task of its own, which is polled only when it was woken.
struct Task<'a, T> {
    work: Pin<Box<dyn Future<Output = T> + Send + 'a>>,
    woken: Arc<Woken>,
}
impl<'a, T> Task<'a, T> {
    fn new(work: impl Future<Output = T> + Send + 'a) -> Self {
        Self {
            work: Box::pin(work),
            woken: Arc::new(Woken(AtomicUsize::new(1))),
        }
    }
    /// Until it sleeps or is done.
    fn run(&mut self) -> Option<T> {
        let waker = Waker::from(Arc::clone(&self.woken));
        let mut cx = Context::from_waker(&waker);
        for _ in 0..1000 {
            if self.woken.0.swap(0, SeqCst) == 0 {
                return None;
            }
            if let Poll::Ready(done) = self.work.as_mut().poll(&mut cx) {
                return Some(done);
            }
        }
        panic!("it wakes itself for ever");
    }
}
type Connected = Result<Tunnel, ConnectError>;
fn connecting(connector: &ProxyConnector) -> Task<'_, Connected> {
    Task::new(async {
        let target = Target::new("x", "o.test", 25).unwrap();
        connector.connect(&target).await
    })
}
fn why(done: Option<Connected>) -> Error {
    match done.expect("it waits") {
        Ok(_) => panic!("it connected"),
        Err(error) => match error.into_error() {
            straumr_proxy::ConnectFailure::Route(f) => f.error,
            other => panic!("{other:?}"),
        },
    }
}

/// The caller that has the turn with the password is not polled again after its first poll.
/// Whoever waits for the turn sees its attempt through, wherever that was, and sends the
/// password only once there is an answer.
#[test]
fn whoever_waits_for_a_login_finishes_the_attempt_before() {
    for reply in [OPEN, REFUSED] {
        // The connection is not there yet, or the password is out already.
        for sent in [false, true] {
            let proxied = Proxied::new(reply);
            if sent {
                proxied.there.open();
            }
            let connector = proxied.connector();
            let (mut parked, mut waiting) = (connecting(&connector), connecting(&connector));
            assert!(parked.run().is_none() && waiting.run().is_none());
            assert_eq!(proxied.asked(), (1, usize::from(sent)));
            if !sent {
                proxied.there.open();
                assert!(waiting.run().is_none());
                assert_eq!(proxied.asked(), (1, 1));
            }
            proxied.answers.open();
            let done = waiting.run();
            if reply == OPEN {
                assert!(done.expect("it waits").is_ok());
                assert_eq!(proxied.asked(), (2, 2));
                assert!(parked.run().unwrap().is_ok());
                assert_eq!(proxied.asked(), (2, 2), "its own is there");
                continue;
            }
            let remembers = |error| match error {
                straumr_proxy::RouteError::Handshake(
                    straumr_proxy::HandshakeError::AuthenticationRejected { remembered },
                ) => remembered,
                error => panic!("{error:?}"),
            };
            assert!(remembers(why(done)));
            assert!(!remembers(why(parked.run())));
            assert_eq!(proxied.asked(), (1, 1), "the password went out again");
        }
    }
}

/// It ends when its own time is up, and leaves the pause that every silence does.
#[test]
fn a_parked_attempt_ends_with_its_own_time() {
    let proxied = Proxied::new(OPEN);
    proxied.there.open();
    let connector = proxied.connector();
    let mut parked = connecting(&connector);
    assert!(parked.run().is_none());
    proxied.clock.advance(CONNECT_TIME - SECOND);
    let mut waiting = connecting(&connector);
    assert!(waiting.run().is_none());
    proxied.clock.advance(SECOND);
    assert!(waiting.run().is_none());
    assert_eq!(proxied.asked(), (1, 1));
    proxied.answers.open();
    assert!(waiting.run().is_none(), "nobody is heard after the time");
    proxied.clock.advance(SECOND * 2);
    assert!(waiting.run().expect("it waits").is_ok());
    assert_eq!(proxied.asked(), (2, 2));
    let late = why(parked.run());
    assert!(matches!(late, Error::Timeout { step, .. } if step == RouteStep::Handshake));
}

/// An attempt that others have finished is still too late for a caller that comes back after
/// its time.
#[test]
fn a_connection_is_not_kept_past_the_time_of_its_caller() {
    let proxied = Proxied::new(OPEN);
    proxied.there.open();
    let connector = proxied.connector();
    let (mut parked, mut waiting) = (connecting(&connector), connecting(&connector));
    assert!(parked.run().is_none() && waiting.run().is_none());
    proxied.answers.open();
    assert!(waiting.run().expect("it waits").is_ok());
    proxied.clock.advance(CONNECT_TIME);
    assert!(matches!(why(parked.run()), Error::Timeout { .. }));
}

/// Neither who waits for the turn nor who waits for the pause after a silence has anything
/// that others need.
#[test]
fn whoever_waits_and_is_not_polled_holds_up_nobody() {
    let proxied = Proxied::new(OPEN);
    proxied.there.open();
    let connector = proxied.connector();
    let mut first = connecting(&connector);
    assert!(first.run().is_none());
    let [mut parked, mut waiting] = [(); 2].map(|()| connecting(&connector));
    assert!(parked.run().is_none() && waiting.run().is_none());
    // The password is out and there was no answer, so there is a pause.
    drop(first);
    assert!(parked.run().is_none() && waiting.run().is_none());
    assert_eq!(proxied.asked(), (1, 1));
    proxied.answers.open();
    proxied.clock.advance(SECOND * 2);
    assert!(waiting.run().expect("it waits").is_ok());
    assert_eq!(proxied.asked(), (2, 2));
    assert!(parked.run().expect("it waits").is_ok());
}

/// The caller whose network panics gets the panic, also if somebody else polled it.
#[test]
fn a_panic_belongs_to_the_caller_of_the_attempt() {
    let count = AtomicUsize::new(0);
    let proxied = Proxied::with(OPEN, move || {
        assert_ne!(count.fetch_add(1, SeqCst), 0, "a network of a test");
    });
    proxied.answers.open();
    let connector = proxied.connector();
    let (mut parked, mut waiting) = (connecting(&connector), connecting(&connector));
    assert!(parked.run().is_none() && waiting.run().is_none());
    proxied.there.open();
    assert!(waiting.run().expect("it waits").is_ok());
    let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parked.run()));
    let Err(panic) = polled else {
        panic!("the panic is lost");
    };
    let told = panic.downcast_ref::<String>().unwrap();
    assert!(told.contains("a network of a test"));
}

/// The sockets and timers of an attempt are those of the runtime that its caller was in.
#[cfg(feature = "tokio")]
#[test]
fn an_attempt_stays_in_its_runtime() {
    use tokio::runtime::{Builder, Handle};
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let proxied = Proxied::with(OPEN, move || {
        let here = Handle::try_current().ok().map(|runtime| runtime.id());
        log.lock().unwrap().push(here);
    });
    proxied.answers.open();
    let connector = proxied.connector();
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let mut parked = Task::new(async {
        let target = Target::new("x", "o.test", 25).unwrap();
        connector.connect_tokio(&target).await
    });
    {
        let _entered = runtime.enter();
        assert!(parked.run().is_none());
    }
    let mut waiting = connecting(&connector);
    assert!(waiting.run().is_none());
    proxied.there.open();
    assert!(waiting.run().expect("it waits").is_ok());
    let own = Some(runtime.handle().id());
    assert_eq!(*seen.lock().unwrap(), [own, None]);
    assert!(parked.run().unwrap().is_ok());
}

type Forwarding<'a> = Task<'a, straumr_dial::ConnectResult<Transport>>;
fn forwarding<'a>(connector: &'a HttpConnector, clock: &Arc<HandClock>) -> Forwarding<'a> {
    Task::new(connector.connect(straumr_dial::Target {
        origin: OriginHost::from_url("http://o.test/".parse().unwrap()).unwrap(),
        address: None,
        preferred_protocol: HttpProtocol::Http1,
        context: straumr_dial::DialContext::new(Default::default()),
        driver: Driver::Blocking,
        deadline: Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off),
        requirement: straumr_dial::RouteRequirement::Any,
    }))
}
type Forward = Box<dyn straumr_dial::ForwardRequest>;
/// What a connection has for its next request, which has so much time.
fn asked(
    done: Option<straumr_dial::ConnectResult<Transport>>,
    clock: &Arc<HandClock>,
    time: straumr_base::time::Timeout,
) -> Forward {
    let TransportRoute::Forward(mut proxy) = done.expect("it waits").unwrap().into_parts().route
    else {
        panic!("it leads to the origin");
    };
    let origin = OriginHost::from_url("http://o.test/".parse().unwrap()).unwrap();
    proxy.request(&origin, &Cutoff::after(clock.handle(), time))
}
/// The same, once the request can go out.
fn ready(mut request: Forward) -> Task<'static, Forward> {
    Task::new(async move {
        std::future::poll_fn(|cx| request.poll_ready(cx)).await;
        request
    })
}

/// A connection for a request to forward has the turn from when there is a request, and not
/// from when it is dialled. Nobody else can see to one that never gets a request.
#[test]
fn a_forwarding_connection_has_no_turn_before_its_request() {
    let proxied = Proxied::new(OPEN);
    proxied.there.open();
    let told = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&told);
    let routes = proxied.connector().on_failure(move |_, error| {
        log.lock()
            .unwrap()
            .push(format!("{:?}", error.route_error().unwrap()));
    });
    let connector = HttpConnector::new(routes.clone()).forward_http();
    let connections = [(); 4].map(|()| forwarding(&connector, &proxied.clock).run());
    assert_eq!(proxied.asked(), (4, 0));
    // However long they were idle, the time of each request is its own.
    proxied.clock.advance(CONNECT_TIME * 2);
    let clock = &proxied.clock;
    let [idle, one, other, brief] = connections;
    let [one, other] =
        [one, other].map(|done| asked(done, clock, straumr_base::time::Timeout::Off));
    let brief = asked(brief, clock, straumr_base::time::Timeout::After(SECOND));

    let turn = ready(one).run().expect("nobody has the turn");
    let mut waiting = ready(other);
    assert!(waiting.run().is_none());
    // Others do not even dial meanwhile.
    let mut tunnel = connecting(&routes);
    let mut third = forwarding(&connector, &proxied.clock);
    assert!(tunnel.run().is_none() && third.run().is_none());
    assert_eq!(proxied.asked(), (4, 0));
    let get = |request: Forward| request.authorize(&straumr_dial::Method::GET, "http://o.test/");
    let mut prepared = get(turn).unwrap();
    assert!(prepared.header.is_some());
    prepared.exchange.before_write().unwrap();
    assert!(waiting.run().is_none());

    // The wait ends with the time that the client gives the request to connect, or with that of
    // the connector.
    let mut brief = ready(brief);
    assert!(brief.run().is_none());
    proxied.clock.advance(SECOND);
    let late = get(brief.run().expect("it waits")).err().unwrap();
    assert_eq!(late.kind(), ErrorKind::ConnectTimeout);
    assert!(waiting.run().is_none());
    proxied.clock.advance(CONNECT_TIME - SECOND);
    let late = get(waiting.run().expect("it waits")).err().unwrap();
    assert_eq!(late.kind(), ErrorKind::ConnectTimeout);
    let timeout = "Timeout { step: Login, limit: Connector }";
    assert!(matches!(why(tunnel.run()), Error::Timeout { step, .. } if step == RouteStep::Login));
    let third = third.run().expect("it waits").err().unwrap();
    assert_eq!(third.kind(), ErrorKind::ConnectTimeout);
    let told = told.lock().unwrap();
    assert_eq!(told[0], timeout.replace("Connector", "Caller"));
    assert_eq!(told[1..], [timeout; 3]);
    drop(told);

    // Nothing was sent, so the next one goes on at once. One without any time is too late only
    // if it has to wait.
    drop(prepared);
    let turn = ready(asked(
        idle,
        clock,
        straumr_base::time::Timeout::After(Duration::ZERO),
    ))
    .run()
    .expect("nobody has the turn");
    assert!(get(turn).is_ok());
    // A driver that does not ask first is told so.
    let done = forwarding(&connector, clock).run();
    let unasked = asked(done, clock, straumr_base::time::Timeout::Off);
    let error = get(unasked).err().unwrap();
    assert!(matches!(error.kind(), ErrorKind::Local(_)), "{error:?}");
}

/// The turn is free by then, and goes to somebody who has the time for it.
#[test]
fn a_turn_that_comes_too_late_is_not_taken() {
    let proxied = Proxied::new(OPEN);
    proxied.there.open();
    let connector = HttpConnector::new(proxied.connector()).forward_http();
    let clock = &proxied.clock;
    let connections = [(); 3].map(|()| forwarding(&connector, clock).run());
    let [first, late, next] =
        connections.map(|done| asked(done, clock, straumr_base::time::Timeout::After(SECOND)));
    let first = ready(first).run().expect("nobody has the turn");
    let mut late = ready(late);
    assert!(late.run().is_none());
    clock.advance(SECOND);
    drop(first);
    let get = |request: Forward| request.authorize(&straumr_dial::Method::GET, "http://o.test/");
    let error = get(late.run().expect("it waits")).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
    assert!(get(ready(next).run().expect("the turn is lost")).is_ok());
}

/// The turn that a forwarded request has ends as ever: with a refusal nobody else sends the
/// password, though their connections are there.
#[test]
fn a_refusal_reaches_connections_that_wait_with_their_request() {
    let proxied = Proxied::new(OPEN);
    proxied.there.open();
    let connector = HttpConnector::new(proxied.connector()).forward_http();
    let clock = &proxied.clock;
    let connections = [(); 2].map(|()| forwarding(&connector, clock).run());
    let [one, other] = connections.map(|done| asked(done, clock, straumr_base::time::Timeout::Off));
    let turn = ready(one).run().unwrap();
    let mut waiting = ready(other);
    assert!(waiting.run().is_none());
    let get = |request: Forward| request.authorize(&straumr_dial::Method::GET, "http://o.test/");
    let refused = get(turn).unwrap().exchange.response(
        straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
        &[b"Basic realm=p"],
        straumr_dial::Dispatch::Sent,
    );
    assert_eq!(
        refused.unwrap_err().kind(),
        ErrorKind::ProxyAuthenticationRejected
    );
    let error = get(waiting.run().expect("it waits")).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRejected);
    assert_eq!(connector.proxies().refusal_count(), 1);
}
