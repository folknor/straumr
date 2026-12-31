//! The connector over a network of the caller's. Only the last test has sockets.
#![cfg(feature = "http-connector")]
#[path = "../network/failover.rs"]
mod failover;
#[path = "../network/forwarding.rs"]
mod forwarding;
#[path = "../network/socks.rs"]
mod socks;
use crate::support;

use futures_lite::{
    AsyncRead, AsyncWrite,
    future::{block_on, poll_once},
};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use straumr_dial::socket::DialError;
use straumr_http::{BlockingClient, Config, ConnectStage, ErrorKind, Request};
use straumr_proxy::{
    Dial, DialStep, DialTarget, Dialling, Found, HttpConnector, Looking, Lookup, Network,
    NetworkStream, Proxy, ProxyConnector, Resolver, Route, RouteError as Error, RouteTaken,
    SystemNetwork, Target,
};
use straumr_test_support::HandClock;

const OPEN: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
const REFUSED: &[u8] = b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=p\r\n\
    X-Why: this\r\nContent-Length: 4\r\n\r\npage";

type Heard = Arc<Mutex<Vec<u8>>>;

/// A peer that answers once it has heard a whole head, or `takes` bytes.
struct Peer {
    heard: Heard,
    takes: usize,
    /// It takes nothing and says nothing.
    full: bool,
    /// It takes everything and says nothing.
    mute: bool,
    /// It has hung up.
    gone: bool,
    reply: io::Cursor<Vec<u8>>,
    /// Nothing follows the reply, not even the end.
    stalls: bool,
    /// What reads fail with first.
    trouble: Vec<io::ErrorKind>,
    reader: Option<Waker>,
}
impl Peer {
    fn new(reply: &[u8]) -> Self {
        Self {
            heard: Heard::default(),
            takes: usize::MAX,
            full: false,
            mute: false,
            gone: false,
            reply: io::Cursor::new(reply.to_vec()),
            stalls: false,
            trouble: Vec::new(),
            reader: None,
        }
    }
}
impl AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let heard = self.heard.lock().unwrap();
        let ready =
            !self.full && !self.mute && (heard.len() == self.takes || heard.ends_with(b"\r\n\r\n"));
        drop(heard);
        if !ready {
            self.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if let Some(kind) = self.trouble.pop() {
            return Poll::Ready(Err(kind.into()));
        }
        match io::Read::read(&mut self.reply, buf) {
            Ok(0) if self.stalls => Poll::Pending,
            read => Poll::Ready(read),
        }
    }
}
impl AsyncWrite for Peer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.full {
            return Poll::Pending;
        }
        if self.gone {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut heard = self.heard.lock().unwrap();
        let n = buf.len().min(self.takes - heard.len());
        heard.extend_from_slice(&buf[..n]);
        drop(heard);
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
        if n == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(n))
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Connects by name, unless told otherwise, and keeps the hosts it was asked for.
struct Fake {
    dialled: Mutex<Vec<String>>,
    lookup: Box<dyn Fn(Lookup) -> Looking + Send + Sync>,
    connect: Box<dyn Fn(Dial) -> Dialling + Send + Sync>,
}
impl Fake {
    fn new(connect: impl Fn(Dial) -> Dialling + Send + Sync + 'static) -> Arc<Self> {
        Self::with(|_| Looking::local(async { Ok(Found::ByName) }), connect)
    }
    fn with(
        lookup: impl Fn(Lookup) -> Looking + Send + Sync + 'static,
        connect: impl Fn(Dial) -> Dialling + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            dialled: Mutex::default(),
            lookup: Box::new(lookup),
            connect: Box::new(connect),
        })
    }
    /// Every connection is to such a peer. What they hear is in one place.
    fn peers(make: impl Fn() -> Peer + Send + Sync + 'static) -> (Arc<Self>, Heard) {
        let heard = Heard::default();
        let log = Arc::clone(&heard);
        let fake = Self::new(move |_| {
            log.lock().unwrap().clear();
            let heard = Arc::clone(&log);
            open(Peer { heard, ..make() })
        });
        (fake, heard)
    }
    fn dialled(&self) -> Vec<String> {
        std::mem::take(&mut *self.dialled.lock().unwrap())
    }
}
impl Network for Fake {
    fn lookup(&self, ask: Lookup) -> Looking {
        (self.lookup)(ask)
    }
    fn connect(&self, ask: Dial) -> Dialling {
        let place = format!("{}:{}", ask.host(), ask.port());
        self.dialled.lock().unwrap().push(place);
        (self.connect)(ask)
    }
}
fn open(peer: Peer) -> Dialling {
    Dialling::local(async { Ok(NetworkStream::new(peer)) })
}
fn fails(error: DialError) -> Dialling {
    Dialling::local(async { Err(error) })
}
fn through(proxies: &[&str], network: &Arc<Fake>) -> ProxyConnector {
    let routes = proxies.iter().map(|p| match *p {
        "direct" => Route::Direct,
        p => Route::Proxy(Proxy::parse(p).unwrap()),
    });
    let network: Arc<dyn Network> = Arc::<Fake>::clone(network);
    ProxyConnector::new(Resolver::routes(routes.collect())).with_network(network)
}
fn origin() -> Target {
    Target::new("x", "o.test", 25).unwrap()
}
fn why<T>(result: Result<T, straumr_proxy::ConnectError>) -> Error {
    match result {
        Ok(_) => panic!("it connected"),
        Err(e) => match e.into_error() {
            straumr_proxy::ConnectFailure::Route(f) => f.error,
            other => panic!("{other:?}"),
        },
    }
}
fn client(connector: HttpConnector) -> BlockingClient {
    BlockingClient::try_new(Config {
        connector: Arc::new(connector),
        ..Config::default()
    })
    .unwrap()
}
fn get(url: &str) -> Request {
    Request::get(url).unwrap()
}

fn own(error: &dyn std::error::Error) -> &Error {
    let source = std::error::Error::source(error).unwrap();
    let source = source.downcast_ref::<straumr_proxy::ConnectError>();
    source.unwrap().route_error().unwrap()
}

/// A failure keeps its step on the way through the client.
#[test]
fn failures_of_the_network_have_their_stage() {
    let refused = || DialError::Unreachable(io::ErrorKind::ConnectionRefused.into());
    let lookup = Fake::with(
        move |_| {
            Looking::local(async move {
                Err(straumr_dial::socket::LookupError::Unknown(
                    io::ErrorKind::ConnectionRefused.into(),
                )
                .into())
            })
        },
        |_| panic!("nothing was found"),
    );
    let nothing = Fake::with(
        |_| Looking::local(async { Ok(Found::Addresses(Vec::new())) }),
        |_| panic!("nothing was found"),
    );
    let connect = Fake::new(move |_| fails(refused()));
    for (fake, stage) in [
        (lookup, ConnectStage::Resolve),
        (nothing, ConnectStage::Resolve),
        (connect, ConnectStage::Dial),
    ] {
        for route in ["direct", "http://proxy.test"] {
            let c = client(HttpConnector::new(through(&[route], &fake)));
            let error = c.send(get("http://o.test/")).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::Connect);
            assert_eq!(error.connect_stage(), Some(stage));
        }
    }
}

/// This host is not looked up anywhere else, and an address not at all.
#[test]
fn what_is_known_is_not_looked_up() {
    let fake = Fake::with(
        |_| panic!("a lookup"),
        |ask| {
            let found: Vec<_> = ask
                .addresses()
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect();
            let expected: &[&str] = match ask.host() {
                "::1" => &["[::1]:25"],
                "192.0.2.1" => &["192.0.2.1:25"],
                "app.localhost" => &["127.0.0.1:25", "[::1]:25"],
                host => panic!("{host}"),
            };
            assert_eq!(found, expected);
            open(Peer::new(b""))
        },
    );
    let c = through(&["direct"], &fake);
    for host in ["[::1]", "192.0.2.1", "app.localhost"] {
        block_on(c.connect(&Target::new("x", host, 25).unwrap())).unwrap();
    }
}

/// What the first of two proxies was waited on when its share of the time ran out.
/// Whether the second is tried, and whether the first one goes behind it afterwards. If it
/// is not tried, the first one has all of the time.
#[test]
fn time_that_runs_out_is_judged_by_what_the_network_said() {
    fn never<T>() -> std::future::Pending<T> {
        std::future::pending()
    }
    /// Pending until the time is up, and then polled once more.
    async fn late(ask: &Dial) {
        std::future::poll_fn(|_| match ask.cutoff().expired() {
            true => Poll::Ready(()),
            false => Poll::Pending,
        })
        .await;
    }
    type Wait = fn(Dial) -> Dialling;
    let looking: fn(Lookup) -> Looking = |ask| ask.asking(never());
    let queued: fn(Lookup) -> Looking = |ask| {
        Looking::local(async move {
            ask.asking(async { Ok(Found::ByName) }).await?;
            never().await
        })
    };
    use straumr_dial::socket::Coverage;
    let silent: Wait = |ask| ask.trying(Coverage::All, never());
    let local: Wait = |_| Dialling::local(never());
    let partial: Wait = |ask| ask.trying(Coverage::Partial, never());
    let began_late: Wait = |ask| {
        Dialling::local(async move {
            late(&ask).await;
            ask.trying(Coverage::All, never()).await
        })
    };
    let queued_before: Wait = |ask| {
        Dialling::local(async move {
            ask.trying(Coverage::All, open(Peer::new(OPEN))).await?;
            ask.trying(Coverage::Partial, never()).await
        })
    };
    let queued_after: Wait = |ask| {
        Dialling::local(async move {
            ask.clone()
                .trying(Coverage::All, open(Peer::new(OPEN)))
                .await?;
            never().await
        })
    };
    for (case, lookup, connect, next, down) in [
        ("looking", Some(looking), silent, true, false),
        ("queued", Some(queued), silent, false, false),
        ("silent", None, silent, true, true),
        ("local", None, local, false, false),
        ("partial", None, partial, true, false),
        ("began late", None, began_late, false, false),
        ("queued before", None, queued_before, true, false),
        ("queued after", None, queued_after, false, false),
    ] {
        let fake = Fake::with(
            move |ask| match lookup {
                Some(lookup) if ask.host() == "a.test" => lookup(ask),
                _ => Looking::local(async { Ok(Found::ByName) }),
            },
            move |ask| match ask.host() {
                "a.test" => connect(ask),
                _ => open(Peer::new(OPEN)),
            },
        );
        let clock = HandClock::new();
        let routes = ["http://a.test", "http://b.test"].map(|p| Proxy::parse(p).unwrap());
        let routes = Resolver::routes(routes.map(Route::Proxy).to_vec());
        let network: Arc<dyn Network> = Arc::<Fake>::clone(&fake);
        let c = ProxyConnector::new_with_clock(routes, clock.handle())
            .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(10)))
            .with_network(network);
        let target = origin();
        let mut connect = Box::pin(c.connect(&target));
        assert!(block_on(poll_once(&mut connect)).is_none(), "{case}");
        clock.advance(Duration::from_secs(5));
        let mut done = block_on(poll_once(&mut connect));
        assert_eq!(done.is_some(), next, "{case}");
        if done.is_none() {
            assert_eq!(
                fake.dialled().len(),
                usize::from(case != "queued"),
                "{case}"
            );
            clock.advance(Duration::from_secs(5));
            done = block_on(poll_once(&mut connect));
        }
        let done = done.expect(case);
        drop(connect);
        match done {
            Ok(tunnel) => {
                let RouteTaken::Proxy(proxy) = tunnel.route() else {
                    panic!("{case}: no proxy");
                };
                assert!(next && proxy.host() == "b.test", "{case}");
                assert!(matches!(tunnel.earlier()[0].error, Error::Timeout { .. }));
            }
            Err(e) => {
                assert!(!next, "{case}: {e:?}");
                assert!(
                    matches!(e.route_error().unwrap(), Error::Timeout { .. }),
                    "{case}"
                );
            }
        }
        // Whoever comes first now.
        fake.dialled();
        let again = block_on(poll_once(Box::pin(c.connect(&target))));
        assert_eq!(again.is_some(), down, "{case}");
    }
}

/// The client gives less time than the connector would take. A proxy that is silent for
/// half of it goes behind the other one, after as many requests as it takes to be sure.
/// Since that one refuses, it is still asked.
#[test]
fn silence_until_the_clients_deadline_counts() {
    const BOTH: [&str; 2] = ["a.test:80", "b.test:80"];
    for (seconds, waits_for_it) in [(5, 1), (2, 2), (1, 3)] {
        let clock = HandClock::new();
        let share = Duration::from_secs(seconds) / 2;
        let (asked, waits) = std::sync::mpsc::channel();
        let hand = Arc::clone(&clock);
        // Ends with the network, which has the sender.
        let ticker = std::thread::spawn(move || {
            while waits.recv().is_ok() {
                while !hand.waiting(straumr_test_support::Wait::One(share)) {
                    std::thread::yield_now();
                }
                hand.advance(share);
            }
        });
        let fake = Fake::new(move |ask| {
            if ask.host() != "a.test" {
                return open(Peer::new(REFUSED));
            }
            let asked = asked.clone();
            ask.clone()
                .trying(straumr_dial::socket::Coverage::All, async move {
                    asked.send(()).unwrap();
                    std::future::pending().await
                })
        });
        let routes = through(&["http://a.test", "http://b.test"], &fake);
        let c = BlockingClient::try_new(Config {
            connector: Arc::new(HttpConnector::new(routes)),
            clock: Some(clock.handle()),
            connect_timeout: straumr_base::time::Timeout::After(
                straumr_http::NonZeroDuration::new(share * 2).unwrap(),
            ),
            ..Config::default()
        })
        .unwrap();
        for n in 0..=waits_for_it {
            let mut order = BOTH;
            if n == waits_for_it {
                order.reverse();
            }
            let error = c.send(get("http://o.test/")).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
            assert_eq!(fake.dialled(), order);
        }
        drop((c, fake));
        straumr_test_support::joined("clock driver", straumr_test_support::patience(), ticker);
    }
}

/// A network that says the time is up while there is some has failed in a way of its own.
#[test]
fn time_that_is_left_has_not_run_out() {
    let fake = Fake::new(|ask| {
        ask.trying(
            straumr_dial::socket::Coverage::All,
            fails(DialError::Expired(straumr_dial::socket::DialWait::Local)),
        )
    });
    let c = through(&["http://a.test", "http://b.test"], &fake);
    assert!(matches!(
        why(block_on(c.connect(&origin()))),
        Error::Dial {
            target: DialTarget::Proxy,
            step: DialStep::Connect,
            source,..} if matches!(source.error(),DialError::Local(_))
    ));
    assert_eq!(fake.dialled(), ["a.test:80"]);
}

/// A stream is read as a socket is.
#[test]
fn troubles_of_a_stream_are_those_of_a_socket() {
    use io::ErrorKind::{ConnectionAborted, Interrupted, TimedOut};
    let with = |trouble: &'static [io::ErrorKind]| {
        let (fake, _) = Fake::peers(|| Peer {
            trouble: trouble.to_vec(),
            ..Peer::new(OPEN)
        });
        let (c, target) = (through(&["http://a.test"], &fake), origin());
        let mut connect = Box::pin(c.connect(&target));
        let mut polls = 0;
        loop {
            polls += 1;
            if let Some(done) = block_on(poll_once(&mut connect)) {
                return (polls, done);
            }
        }
    };
    // Each lets others have a turn.
    let (polls, tunnel) = with(&[Interrupted, Interrupted]);
    assert!(tunnel.is_ok() && polls == 3, "{polls}");
    let error = why(with(&[TimedOut]).1);
    assert!(
        matches!(&error, straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Io(e)) if e.kind() == ConnectionAborted)
    );
}

/// Blocking code gets a socket or nothing. The proxy is not asked for a tunnel that
/// nobody could use, and is not taken for one that is down.
#[test]
fn blocking_code_needs_a_socket() {
    let (fake, heard) = Fake::peers(|| Peer::new(OPEN));
    for (routes, first) in [
        (&["direct"][..], "o.test:25"),
        (&["http://u:p@a.test", "http://b.test"], "a.test:80"),
    ] {
        let c = through(routes, &fake);
        for _ in 0..2 {
            assert!(matches!(
                why(c.connect_blocking(&origin())),
                Error::BlockingStream
            ));
            assert_eq!(fake.dialled(), [first]);
            assert!(heard.lock().unwrap().is_empty());
        }
        let tunnel = block_on(c.connect(&origin())).unwrap();
        let error = tunnel.into_blocking().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        fake.dialled();
    }
}

/// What a proxy says on one network is not held against it on another.
#[test]
fn another_network_begins_with_no_memory() {
    let fake = Fake::new(|ask| match ask.host() {
        "a.test" => fails(DialError::Unreachable(
            io::ErrorKind::ConnectionRefused.into(),
        )),
        _ => open(Peer::new(REFUSED)),
    });
    let c = through(&["http://a.test", "http://u:p@b.test"], &fake);
    let anew = || {
        let network: Arc<dyn Network> = Arc::<Fake>::clone(&fake);
        c.clone().with_network(network)
    };
    // The first is down and the second refuses the login. A clone knows it too: it has the
    // second in front now, whose login it does not send. That leaves the first, which can
    // be there again.
    let learn = |c: &ProxyConnector| {
        assert!(matches!(
            why(block_on(c.connect(&origin()))),
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRejected { remembered: false }
            )
        ));
        assert_eq!(fake.dialled(), ["a.test:80", "b.test:80"]);
        assert!(block_on(c.clone().check(&origin())).is_ok());
        assert!(matches!(
            why(block_on(c.clone().connect(&origin()))),
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRejected { remembered: true }
            )
        ));
        assert_eq!(fake.dialled(), ["a.test:80"]);
    };
    let before = anew();
    learn(&c);
    // Neither one made before nor one made after knows any of it.
    for other in [before, anew()] {
        learn(&other);
    }
}

/// A stream can hold what it took. What it holds of a TLS handshake when the time is up
/// stays there.
#[test]
fn nothing_held_back_is_sent_too_late() {
    struct Slow(Arc<AtomicUsize>);
    impl AsyncRead for Slow {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Slow {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0.fetch_add(1, SeqCst);
            Poll::Pending
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let flushes = Arc::new(AtomicUsize::new(0));
    let asked = Arc::clone(&flushes);
    let fake = Fake::new(move |_| {
        let stream = Slow(Arc::clone(&asked));
        Dialling::local(async { Ok(NetworkStream::new(stream)) })
    });
    let clock = HandClock::new();
    let second = Duration::from_secs(1);
    let route = Route::Proxy(Proxy::parse("https://localhost").unwrap());
    let c = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
        .with_timeout(straumr_base::time::Timeout::After(second))
        .with_proxy_tls(support::identity(&[]).1)
        .with_network(fake);
    let target = origin();
    let mut connect = Box::pin(c.connect(&target));
    assert!(block_on(poll_once(&mut connect)).is_none());
    let before = flushes.load(SeqCst);
    assert!(before > 0);
    clock.advance(second);
    let error = why(block_on(poll_once(&mut connect)).unwrap());
    assert!(matches!(error, Error::Timeout { .. }));
    assert_eq!(flushes.load(SeqCst), before);
}

/// What the client's resolver says of a proxy's name decides whether there is a next
/// route, and whether this proxy is remembered as down.
#[test]
fn the_clients_resolver_says_whose_failure_a_lookup_is() {
    use straumr_dial::socket::LookupError;
    type Answer = fn() -> Result<Vec<std::net::SocketAddr>, LookupError>;
    struct Says(Answer, Arc<Mutex<Vec<String>>>);
    impl straumr_dial::Resolver for Says {
        fn resolve(&self, host: &str, _: u16) -> straumr_dial::Resolve {
            self.1.lock().unwrap().push(host.to_owned());
            let answer = if host == "a.test" {
                (self.0)()
            } else {
                Err(LookupError::Local(io::ErrorKind::Other.into()))
            };
            Box::pin(async { answer })
        }
    }
    let (both, first) = (&["a.test", "b.test"][..], &["a.test"][..]);
    let turned = &["b.test", "a.test"][..];
    for (answer, asked, again) in [
        (
            (|| Err(LookupError::Local(io::ErrorKind::Other.into()))) as Answer,
            first,
            first,
        ),
        (
            || Err(LookupError::Unknown(io::ErrorKind::NetworkDown.into())),
            both,
            both,
        ),
        // The proxy is down, and so the other one comes first, and fails on this side.
        (|| Ok(Vec::new()), both, turned),
        (
            || Err(LookupError::Missing(io::ErrorKind::NotFound.into())),
            both,
            turned,
        ),
        (
            || Err(LookupError::Unknown(io::ErrorKind::TimedOut.into())),
            both,
            both,
        ),
    ] {
        let routes = ["http://a.test", "http://b.test"].map(|p| Proxy::parse(p).unwrap());
        let routes = Resolver::routes(routes.map(Route::Proxy).into());
        let log = Arc::default();
        let c = BlockingClient::try_new(Config {
            connector: Arc::new(HttpConnector::new(ProxyConnector::new(routes))),
            dial: straumr_dial::DialOptions {
                resolver: Some(Arc::new(Says(answer, Arc::clone(&log)))),
                ..Default::default()
            },
            ..Config::default()
        })
        .unwrap();
        for expected in [asked, again] {
            let error = c.send(get("http://o.test/")).err().unwrap();
            assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
            assert_eq!(std::mem::take(&mut *log.lock().unwrap()), expected);
        }
    }
}

/// A network around that of the system, with real sockets.
#[test]
fn a_request_can_be_passed_on_to_the_system() {
    struct Around;
    impl Network for Around {
        fn lookup(&self, ask: Lookup) -> Looking {
            SystemNetwork.lookup(ask)
        }
        fn connect(&self, ask: Dial) -> Dialling {
            Dialling::local(async move {
                assert!(ask.stream_kind() == straumr_proxy::StreamKind::BlockingSocket);
                futures_lite::future::yield_now().await;
                SystemNetwork.connect(ask.clone()).await
            })
        }
    }
    let greeter = support::greeter();
    let at = greeter.address();
    let target = Target::new("x", &at.ip().to_string(), at.port()).unwrap();
    let c = ProxyConnector::new(Resolver::routes(vec![Route::Direct]));
    let mut tunnel = c
        .with_network(Arc::new(Around))
        .connect_blocking(&target)
        .unwrap();
    let mut hello = [0; 6];
    io::Read::read_exact(&mut tunnel, &mut hello).unwrap();
    assert_eq!(&hello, b"hello\n");
    // It connects by name only for whoever does so itself.
    let by_name = Fake::new(|ask| SystemNetwork.connect(ask));
    let c = through(&["direct"], &by_name);
    assert!(matches!(
        why(block_on(c.connect(&origin()))),
        Error::Dial {
            source,..} if matches!(source.error(),DialError::Invalid(straumr_dial::socket::InvalidAddress::Missing))
    ));
}
