//! The connector over a network of the caller's. Only the last test has sockets.
#![cfg(feature = "http-connector")]
mod support;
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
use straumr_http::{BlockingClient, Config, ConnectStage, ErrorKind, Request};
use straumr_proxy::{
    Dial, DialError, DialStep, DialTarget, Dialling, Error, Found, HttpConnector, Looking, Lookup,
    Network, NetworkStream, Proxy, ProxyConnector, Resolver, Route, RouteTaken, SystemNetwork,
    Target, UnsupportedFeature,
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
        Self::with(|_| Box::pin(async { Ok(Found::ByName) }), connect)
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
    Box::pin(async { Ok(NetworkStream::new(peer)) })
}
fn fails(error: DialError) -> Dialling {
    Box::pin(async { Err(error) })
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
        Err(e) => e.into_error(),
    }
}
fn client(connector: HttpConnector) -> BlockingClient {
    BlockingClient::new(Config {
        connector: Arc::new(connector),
        ..Config::default()
    })
}
fn get(url: &str) -> Request {
    Request::get(url).unwrap()
}
/// Whether a connection that forwards has the turn with its login, if there is one.
fn has_turn(route: &mut straumr_http::TransportRoute) -> bool {
    let straumr_http::TransportRoute::Forward(proxy) = route else {
        panic!("it leads to the origin");
    };
    let mut cx = Context::from_waker(Waker::noop());
    proxy.poll_ready(&mut cx).is_ready()
}
/// What a driver does with a connection that forwards, for `http://o.test/`.
fn authorize(
    mut route: straumr_http::TransportRoute,
) -> straumr_http::Result<straumr_http::PreparedForward> {
    assert!(has_turn(&mut route));
    let straumr_http::TransportRoute::Forward(proxy) = route else {
        panic!("it leads to the origin");
    };
    proxy.authorize(&straumr_http::Method::GET, "http://o.test/")
}
fn own(error: &straumr_http::Error) -> &Error {
    let source = std::error::Error::source(error).unwrap();
    let source = source.downcast_ref::<straumr_proxy::ConnectError>();
    source.unwrap().error()
}

/// All of a configured connector under a client: what the proxy hears, the response, and
/// what is remembered of the login.
#[test]
fn a_forwarded_refusal_without_a_socket() {
    let (fake, heard) = Fake::peers(|| Peer::new(REFUSED));
    let told = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&told);
    let routes = through(&["http://u:p@proxy.test:8080"], &fake)
        .on_failure(move |_, e| log.lock().unwrap().push(format!("{:?}", e.error())));
    let connector = HttpConnector::new(routes).forward_http();
    let c = client(connector.clone().refusals_as_responses());
    let response = c.send(get("http://o.test/a?b")).unwrap();
    assert_eq!(response.status, 407);
    assert_eq!(response.headers["x-why"], "this");
    assert_eq!(response.text().unwrap(), "page");
    let head = String::from_utf8(heard.lock().unwrap().clone()).unwrap();
    assert!(head.starts_with("GET http://o.test/a?b HTTP/1.1\r\n"));
    let mut logins = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .filter(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"));
    assert_eq!(logins.next().unwrap().1, "Basic dTpw");
    assert_eq!(fake.dialled(), ["proxy.test:8080"]);
    let fresh = "AuthenticationRejected { remembered: false }";
    assert_eq!(*told.lock().unwrap(), [fresh]);

    let error = c.send(get("http://o.test/")).err().unwrap();
    assert!(matches!(
        own(&error),
        Error::AuthenticationRejected { remembered: true }
    ));
    assert!(fake.dialled().is_empty());

    // Without the option the same reply is an error.
    let c = client(HttpConnector::new(through(&["http://u:p@p.test"], &fake)).forward_http());
    let error = c.send(get("http://o.test/")).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRejected);
}

/// For a driver of somebody else's. Whoever waits to try the same password goes on as
/// soon as the login fails, though the connection is still held.
#[test]
fn a_login_that_cannot_be_made_gives_up_its_turn() {
    use straumr_http::{Connector, Cutoff, Driver, LocalKind, OriginHost, Protocol, Transport};
    use straumr_proxy::straumr_crypto::rng::EntropySource;
    let (fake, _) =
        Fake::peers(|| Peer::new(support::asks("Digest realm=r, nonce=n, qop=auth").as_bytes()));
    let source = Arc::new(support::Halting::default());
    // One clock for the login's backoff and the deadlines, which stands still.
    let clock = HandClock::new();
    let route = Route::Proxy(Proxy::parse("http://u:p@proxy.test").unwrap());
    let network: Arc<dyn Network> = Arc::<Fake>::clone(&fake);
    let routes = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
        .with_network(network)
        .with_entropy(Arc::clone(&source) as Arc<dyn EntropySource>);
    let connector = HttpConnector::new(routes).forward_http();
    let error = client(connector.clone()).send(get("http://o.test/"));
    let error = error.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
    assert_eq!(fake.dialled().len(), 1);

    let connect = || {
        connector.connect(straumr_http::Target {
            origin: OriginHost::from_url("http://o.test/".parse().unwrap()).unwrap(),
            address: None,
            preferred_protocol: Protocol::Http1,
            context: straumr_http::DialContext::new(Default::default()),
            driver: Driver::Blocking,
            deadline: Cutoff::after(clock.handle(), Duration::from_secs(10)),
            requirement: straumr_http::RouteRequirement::Any,
        })
    };
    let Transport { mut route, io, .. } = block_on(poll_once(connect()))
        .expect("it waits for nobody")
        .unwrap();
    assert!(has_turn(&mut route));
    assert_eq!(fake.dialled().len(), 1);
    let mut waiting = connect();
    assert!(block_on(poll_once(&mut waiting)).is_none());
    assert!(fake.dialled().is_empty());

    let error = authorize(route).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Local(LocalKind::Random));
    assert!(matches!(own(&error), Error::Entropy(_)));
    let next = block_on(poll_once(&mut waiting)).expect("still waits");
    assert_eq!(fake.dialled().len(), 1);
    drop(io);

    source.0.store(true, SeqCst);
    let header = authorize(next.unwrap().route).unwrap().header.unwrap();
    let header = header.to_str().unwrap();
    assert!(header.starts_with("Digest ") && header.contains("nc=00000001"));
}

/// The next attempt with a password waits only if this one can have sent it, whatever
/// becomes of the write, and whoever still holds the connection.
#[test]
fn a_login_is_in_doubt_once_the_stream_can_have_taken_it() {
    use straumr_http::{Connector, Cutoff, Driver, OriginHost, Protocol, Transport};
    #[derive(Clone, Copy, Debug)]
    enum Write {
        Takes(usize),
        Waits,
        Fails,
        Panics,
    }
    use Write::*;
    struct Scripted(std::slice::Iter<'static, Write>);
    impl AsyncRead for Scripted {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Scripted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.0.next() {
                Some(&Takes(n)) => Poll::Ready(Ok(n)),
                Some(Waits) | None => Poll::Pending,
                Some(Fails) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Some(Panics) => panic!("a stream that panics"),
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let (basic, waits_to_be_asked) = ("http://u:p@proxy.test", "http://a%3Ab:p@proxy.test");
    for (login, bytes, writes, doubt) in [
        (basic, &b"GET"[..], &[][..], false),
        (basic, b"GET", &[Waits], false),
        (basic, b"GET", &[Takes(0), Waits], false),
        (basic, b"", &[Fails], false),
        (basic, b"GET", &[Takes(1)], true),
        (basic, b"GET", &[Takes(1), Waits, Takes(0)], true),
        (basic, b"GET", &[Waits, Fails], true),
        (basic, b"GET", &[Panics], true),
        // The password is not in it.
        (waits_to_be_asked, b"GET", &[Takes(3), Fails], false),
    ] {
        let case = format!("{login} {writes:?}");
        let fake = Fake::new(move |_| {
            let stream = Scripted(writes.iter());
            Box::pin(async { Ok(NetworkStream::new(stream)) })
        });
        let clock = HandClock::new();
        let route = Route::Proxy(Proxy::parse(login).unwrap());
        let routes = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
            .with_network(Arc::<Fake>::clone(&fake) as Arc<dyn Network>);
        let connector = HttpConnector::new(routes).forward_http();
        let connect = || {
            connector.connect(straumr_http::Target {
                origin: OriginHost::from_url("http://o.test/".parse().unwrap()).unwrap(),
                address: None,
                preferred_protocol: Protocol::Http1,
                context: straumr_http::DialContext::new(Default::default()),
                driver: Driver::Blocking,
                deadline: Cutoff::after(clock.handle(), Duration::from_secs(10)),
                requirement: straumr_http::RouteRequirement::Any,
            })
        };
        let Transport { route, mut io, .. } = block_on(poll_once(connect())).unwrap().unwrap();
        let mut prepared = authorize(route).unwrap();
        assert_eq!(prepared.header.is_some(), login == basic, "{case}");
        prepared.exchange.before_write().unwrap();
        for step in writes {
            prepared.exchange.before_write().unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let write =
                std::panic::AssertUnwindSafe(|| Pin::new(&mut *io).poll_write(&mut cx, bytes));
            let written = std::panic::catch_unwind(write);
            let as_scripted = match (step, &written) {
                (Takes(n), Ok(Poll::Ready(Ok(taken)))) => n == taken,
                (Waits, Ok(Poll::Pending))
                | (Fails, Ok(Poll::Ready(Err(_))))
                | (Panics, Err(_)) => true,
                _ => false,
            };
            assert!(as_scripted, "{case}: {written:?}");
        }
        let mut next = connect();
        assert!(block_on(poll_once(&mut next)).is_none(), "{case}: no turn");
        drop(prepared);
        let mut opened = block_on(poll_once(&mut next));
        assert_eq!(opened.is_none(), doubt, "{case}");
        if doubt {
            clock.advance(Duration::from_secs(2));
            opened = block_on(poll_once(&mut next));
        }
        assert!(matches!(opened, Some(Ok(_))), "{case}");
        drop(io);
    }
}

/// The same under the client: the proxy accepts connections and takes nothing.
#[test]
fn a_request_that_never_left_does_not_slow_the_next() {
    let (fake, heard) = Fake::peers(|| Peer {
        full: true,
        ..Peer::new(OPEN)
    });
    // The login's backoff would never end.
    let clock = HandClock::new();
    let route = Route::Proxy(Proxy::parse("http://u:p@proxy.test").unwrap());
    let routes = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
        .with_network(Arc::<Fake>::clone(&fake) as Arc<dyn Network>);
    let c = client(HttpConnector::new(routes).forward_http());
    for _ in 0..2 {
        let mut request = get("http://o.test/");
        request.head_timeout = Some(Duration::from_millis(20));
        let error = c.send(request).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::HeadTimeout);
        assert_eq!(fake.dialled().len(), 1);
    }
    assert!(heard.lock().unwrap().is_empty());
}

/// A proxy that did not wait for the login has not refused it.
#[test]
fn an_early_refusal_is_not_remembered() {
    let (fake, _) = Fake::peers(|| Peer {
        takes: 5,
        ..Peer::new(REFUSED)
    });
    let routes = through(&["http://u:p@proxy.test"], &fake).with_login_backoff(Duration::ZERO);
    let c = client(
        HttpConnector::new(routes)
            .forward_http()
            .refusals_as_responses(),
    );
    for _ in 0..2 {
        assert_eq!(c.send(get("http://o.test/")).unwrap().status, 407);
        assert_eq!(fake.dialled().len(), 1);
    }
}

#[test]
fn a_refused_tunnel_is_an_error_whatever_the_option() {
    let (fake, heard) = Fake::peers(|| Peer::new(REFUSED));
    let routes = through(&["http://u:p@proxy.test"], &fake);
    let c = client(HttpConnector::new(routes).refusals_as_responses());
    let error = c.send(get("http://o.test/")).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRejected);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Connector));
    assert!(heard.lock().unwrap().starts_with(b"CONNECT o.test:80 "));
}

/// A failure keeps its step on the way through the client.
#[test]
fn failures_of_the_network_have_their_stage() {
    let refused = || DialError::Unreachable(io::ErrorKind::ConnectionRefused.into());
    let lookup = Fake::with(
        move |_| Box::pin(async move { Err(refused()) }),
        |_| panic!("nothing was found"),
    );
    let nothing = Fake::with(
        |_| Box::pin(async { Ok(Found::Addresses(Vec::new())) }),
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

/// SOCKS 5 is told an address, which is looked up on this side and has the port that was
/// asked for. A network that knows only names cannot give one.
#[test]
fn a_local_socks_lookup_goes_through_the_network() {
    let make = |found: Found| {
        let heard = Heard::default();
        let log = Arc::clone(&heard);
        let fake = Fake::with(
            move |ask| {
                let origin = ask.target() == DialTarget::Origin;
                assert_eq!(ask.needs_address(), origin);
                assert_eq!(ask.host(), if origin { "o.test" } else { "s.test" });
                let found = if origin { found.clone() } else { Found::ByName };
                Box::pin(async { Ok(found) })
            },
            move |ask| {
                assert!(ask.addresses().is_empty());
                let mut peer = Peer::new(&[5, 0]);
                peer.takes = 3;
                peer.heard = Arc::clone(&log);
                open(peer)
            },
        );
        (fake, heard)
    };
    let (fake, _) = make(Found::ByName);
    let c = through(&["socks5://s.test"], &fake);
    assert!(matches!(
        why(block_on(c.connect(&origin()))),
        Error::Dial {
            target: DialTarget::Origin,
            step: DialStep::Lookup,
            source: DialError::Local(_)
        }
    ));
    assert!(fake.dialled().is_empty());

    // The greeting alone, as this peer hears no more.
    let wrong_port = Found::Addresses(vec!["192.0.2.7:9".parse().unwrap()]);
    let (fake, heard) = make(wrong_port);
    let c = through(&["socks5://s.test"], &fake);
    let target = origin();
    let mut connect = Box::pin(c.connect(&target));
    assert!(block_on(poll_once(&mut connect)).is_none());
    assert_eq!(*heard.lock().unwrap(), [5, 1, 0]);
    drop(connect);

    // All of the exchange.
    let found = Found::Addresses(vec!["192.0.2.7:9".parse().unwrap()]);
    let heard = Heard::default();
    let log = Arc::clone(&heard);
    let fake = Fake::with(
        move |ask| {
            let found = if ask.needs_address() {
                found.clone()
            } else {
                Found::ByName
            };
            Box::pin(async { Ok(found) })
        },
        move |_| open_socks(&log),
    );
    let c = through(&["socks5://s.test"], &fake);
    block_on(c.connect(&target)).unwrap();
    let request = [5, 1, 0, 1, 192, 0, 2, 7, 0, 25];
    assert_eq!(heard.lock().unwrap()[3..], request);
}
/// Answers each message of an open SOCKS 5 proxy.
fn open_socks(heard: &Heard) -> Dialling {
    socks_that_says(heard, 0)
}
/// The same with this code for the target.
fn socks_that_says(heard: &Heard, code: u8) -> Dialling {
    struct Socks(Heard, usize, u8);
    impl AsyncRead for Socks {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let all = [5, 0, 5, self.2, 0, 1, 0, 0, 0, 0, 0, 0];
            let ready = if self.0.lock().unwrap().len() > 3 {
                12
            } else {
                2
            };
            let n = buf.len().min(ready - self.1);
            buf[..n].copy_from_slice(&all[self.1..self.1 + n]);
            self.1 += n;
            Poll::Ready(Ok(n))
        }
    }
    impl AsyncWrite for Socks {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let stream = Socks(Arc::clone(heard), 0, code);
    Box::pin(async { Ok(NetworkStream::new(stream)) })
}

/// A proxy is asked for the second address of an origin on a new connection. Somebody else
/// finds it down before that is there. It answers on it, which is news to all.
#[test]
fn an_answer_is_news_on_every_connection() {
    let there = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (count, open_now) = (AtomicUsize::new(0), Arc::clone(&there));
    let fake = Fake::with(
        |ask| {
            let addresses = ["192.0.2.7:9", "192.0.2.8:9"].map(|a| a.parse().unwrap());
            let found = match ask.needs_address() {
                true => Found::Addresses(addresses.to_vec()),
                false => Found::ByName,
            };
            Box::pin(async { Ok(found) })
        },
        move |ask| {
            if ask.host() == "b.test" {
                return open(Peer::new(OPEN));
            }
            let heard = Heard::default();
            match count.fetch_add(1, SeqCst) {
                // The host is unreachable.
                0 => socks_that_says(&heard, 4),
                1 => {
                    let there = Arc::clone(&open_now);
                    Box::pin(async move {
                        ask.trying(true)?;
                        std::future::poll_fn(|_| match there.load(SeqCst) {
                            true => Poll::Ready(()),
                            false => Poll::Pending,
                        })
                        .await;
                        open_socks(&heard).await
                    })
                }
                2 => fails(DialError::Unreachable(
                    io::ErrorKind::ConnectionRefused.into(),
                )),
                _ => open_socks(&heard),
            }
        },
    );
    let c = through(&["socks5://a.test", "http://b.test"], &fake);
    let (target, other) = (origin(), Target::new("x", "192.0.2.9", 25).unwrap());
    let mut first = Box::pin(c.connect(&target));
    assert!(block_on(poll_once(&mut first)).is_none());
    assert_eq!(fake.dialled(), ["a.test:1080", "a.test:1080"]);
    block_on(c.connect(&other)).unwrap();
    assert_eq!(fake.dialled(), ["a.test:1080", "b.test:80"]);
    there.store(true, SeqCst);
    assert!(block_on(poll_once(&mut first)).unwrap().is_ok());
    block_on(c.connect(&other)).unwrap();
    assert_eq!(fake.dialled(), ["a.test:1080"]);
}

/// The proxy is asked for one address after the other, and what it said last is the error.
/// Silence after that takes nothing back.
#[test]
fn the_latest_refusal_of_a_socks_proxy_counts() {
    type Then = fn() -> Dialling;
    let silent: Then = || fails(DialError::Silent(io::ErrorKind::TimedOut.into()));
    let gone: Then = || {
        fails(DialError::Unreachable(
            io::ErrorKind::ConnectionRefused.into(),
        ))
    };
    for (codes, then, expected) in [
        (&[3, 5][..], None, 5),
        (&[3, 5], Some(silent), 5),
        (&[3, 5], Some(gone), 5),
        (&[3, 5, 4], Some(silent), 4),
        // It has said something else since, which ends it.
        (&[3, 5, 1], Some(silent), 1),
    ] {
        let count = AtomicUsize::new(0);
        let addresses = codes.len() + usize::from(then.is_some());
        let fake = Fake::with(
            move |ask| {
                let list = (1..=addresses).map(|n| format!("192.0.2.{n}:9").parse().unwrap());
                let found = match ask.needs_address() {
                    true => Found::Addresses(list.collect()),
                    false => Found::ByName,
                };
                Box::pin(async { Ok(found) })
            },
            move |_| match codes.get(count.fetch_add(1, SeqCst)) {
                Some(code) => socks_that_says(&Heard::default(), *code),
                None => then.unwrap()(),
            },
        );
        let c = through(&["socks5://a.test", "direct"], &fake);
        let error = why(block_on(c.connect(&origin())));
        assert!(
            matches!(&error, Error::Socks(reply) if reply.code() == expected),
            "{error:?}"
        );
        let tried = addresses - usize::from(expected == 1);
        assert_eq!(fake.dialled().len(), tried);
    }
}

/// This host is not looked up anywhere else, and an address not at all.
#[test]
fn what_is_known_is_not_looked_up() {
    let fake = Fake::with(
        |_| panic!("a lookup"),
        |ask| {
            let found: Vec<_> = ask.addresses().iter().map(ToString::to_string).collect();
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
    let looking: fn(Lookup) -> Looking = |ask| {
        Box::pin(async move {
            ask.asking()?;
            never().await
        })
    };
    let queued: fn(Lookup) -> Looking = |ask| {
        Box::pin(async move {
            ask.asking()?;
            ask.waiting_here();
            never().await
        })
    };
    let silent: Wait = |ask| {
        Box::pin(async move {
            ask.trying(true)?;
            never().await
        })
    };
    let unreported: Wait = |_| Box::pin(never());
    let partial: Wait = |ask| {
        Box::pin(async move {
            ask.trying(false)?;
            never().await
        })
    };
    let began_late: Wait = |ask| {
        Box::pin(async move {
            late(&ask).await;
            ask.trying(true)?;
            never().await
        })
    };
    let queued_before: Wait = |ask| {
        Box::pin(async move {
            ask.trying(true)?;
            ask.waiting_here();
            ask.trying(false)?;
            never().await
        })
    };
    let queued_after: Wait = |ask| {
        Box::pin(async move {
            let clone = ask.clone();
            clone.trying(true)?;
            ask.waiting_here();
            never().await
        })
    };
    for (case, lookup, connect, next, down) in [
        ("looking", Some(looking), silent, true, true),
        ("queued", Some(queued), silent, false, false),
        ("silent", None, silent, true, true),
        ("unreported", None, unreported, false, false),
        ("partial", None, partial, true, false),
        ("began late", None, began_late, false, false),
        ("queued before", None, queued_before, true, false),
        ("queued after", None, queued_after, false, false),
    ] {
        let fake = Fake::with(
            move |ask| match lookup {
                Some(lookup) if ask.host() == "a.test" => lookup(ask),
                _ => Box::pin(async { Ok(Found::ByName) }),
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
            .with_timeout(Duration::from_secs(10))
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
                assert!(next && format!("{proxy:?}").contains("b.test"), "{case}");
                assert!(matches!(tunnel.earlier()[0].error, Error::Timeout { .. }));
            }
            Err(e) => {
                assert!(!next, "{case}: {e:?}");
                assert!(matches!(e.error(), Error::Timeout { .. }), "{case}");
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
        std::thread::spawn(move || {
            while waits.recv().is_ok() {
                while !hand.waits(share) {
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
            Box::pin(async move {
                ask.trying(true)?;
                asked.send(()).unwrap();
                std::future::pending().await
            })
        });
        let routes = through(&["http://a.test", "http://b.test"], &fake);
        let c = BlockingClient::new(Config {
            connector: Arc::new(HttpConnector::new(routes)),
            clock: Some(clock.handle()),
            connect_timeout: share * 2,
            ..Config::default()
        });
        for n in 0..=waits_for_it {
            let mut order = BOTH;
            if n == waits_for_it {
                order.reverse();
            }
            let error = c.send(get("http://o.test/")).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
            assert_eq!(fake.dialled(), order);
        }
    }
}

/// `a.test` and `b.test` with ten seconds on a clock of the test's, and what each does.
struct Two {
    clock: Arc<HandClock>,
    fake: Arc<Fake>,
    connector: ProxyConnector,
    peers: Arc<Mutex<[Does; 2]>>,
    queued: Arc<Mutex<Vec<Dial>>>,
}
#[derive(Clone, Copy, PartialEq)]
enum Does {
    Open,
    Refuse,
    /// Connects and says nothing.
    Mute,
    /// The same after so many milliseconds.
    MuteLater(u64),
    /// Takes so many milliseconds to connect, and then does it.
    OpenLater(u64),
    RefuseLater(u64),
    /// Begins to answer after so many, and never ends.
    StallLater(u64),
    /// Nobody answers its address.
    Silent,
    /// Connects and hangs up at once.
    Close,
    /// Hears a whole head first.
    CloseLater,
    /// Is not there.
    Fail,
    /// All of the time goes by, for the others as well.
    Hang,
    /// Opens after so many milliseconds, but 20 more go by just then.
    OpenSlipping(u64),
    /// Waits for so many, and then 1100 more go by at once.
    HangLater(u64),
    /// Waits here for a place to dial from.
    Queued,
}
impl Two {
    fn new(routes: &[&str], a: Does, b: Does) -> Self {
        let clock = HandClock::new();
        let peers = Arc::new(Mutex::new([a, b]));
        let (does, hand) = (Arc::clone(&peers), Arc::clone(&clock));
        let queued = Arc::default();
        let queue: Arc<Mutex<Vec<Dial>>> = Arc::clone(&queued);
        let fake = Fake::new(move |ask| {
            let does = match ask.host() {
                "c.test" => Does::RefuseLater(2100),
                host => does.lock().unwrap()[usize::from(host == "b.test")],
            };
            let later = |ask: Dial, millis: u64, peer: Peer| -> Dialling {
                let left = ask.cutoff().left();
                let left = left.saturating_sub(Duration::from_millis(millis));
                Box::pin(async move {
                    ask.trying(true)?;
                    std::future::poll_fn(|_| match ask.cutoff().left() > left {
                        true => Poll::Pending,
                        false => Poll::Ready(()),
                    })
                    .await;
                    Ok(NetworkStream::new(peer))
                })
            };
            let mute = || Peer {
                mute: true,
                ..Peer::new(b"")
            };
            match does {
                Does::Open => open(Peer::new(OPEN)),
                Does::Refuse => open(Peer::new(b"HTTP/1.1 403 No\r\n\r\n")),
                Does::Mute => open(mute()),
                Does::MuteLater(millis) => later(ask, millis, mute()),
                Does::Silent => Box::pin(async move {
                    ask.trying(true)?;
                    std::future::pending().await
                }),
                Does::OpenLater(millis) => later(ask, millis, Peer::new(OPEN)),
                Does::RefuseLater(millis) => later(ask, millis, Peer::new(REFUSED)),
                Does::StallLater(millis) => later(
                    ask,
                    millis,
                    Peer {
                        stalls: true,
                        ..Peer::new(b"HTTP/1.1 200")
                    },
                ),
                Does::Close => open(Peer {
                    gone: true,
                    ..Peer::new(b"")
                }),
                Does::CloseLater => open(Peer::new(b"")),
                Does::Fail => fails(DialError::Unreachable(
                    io::ErrorKind::ConnectionRefused.into(),
                )),
                Does::Queued => {
                    ask.waiting_here();
                    queue.lock().unwrap().push(ask);
                    Box::pin(std::future::pending())
                }
                Does::HangLater(millis) => {
                    let hand = Arc::clone(&hand);
                    let waits = later(ask, millis, mute());
                    Box::pin(async move {
                        drop(waits.await);
                        hand.slip(Duration::from_millis(1100));
                        Err(DialError::Expired)
                    })
                }
                Does::OpenSlipping(millis) => {
                    let hand = Arc::clone(&hand);
                    let opens = later(ask, millis, Peer::new(OPEN));
                    Box::pin(async move {
                        let stream = opens.await;
                        hand.slip(Duration::from_millis(20));
                        stream
                    })
                }
                Does::Hang => {
                    let hand = Arc::clone(&hand);
                    Box::pin(async move {
                        ask.trying(true)?;
                        hand.slip(Duration::from_secs(60));
                        Err(DialError::Expired)
                    })
                }
            }
        });
        let routes = routes.iter().map(|p| match *p {
            "direct" => Route::Direct,
            p => Route::Proxy(Proxy::parse(p).unwrap()),
        });
        let connector =
            ProxyConnector::new_with_clock(Resolver::routes(routes.collect()), clock.handle())
                .with_timeout(Duration::from_secs(10))
                .with_network(Arc::<Fake>::clone(&fake) as Arc<dyn Network>);
        Self {
            clock,
            fake,
            connector,
            peers,
            queued,
        }
    }
    fn now(&self, a: Does, b: Does) {
        *self.peers.lock().unwrap() = [a, b];
    }
    /// A connection, with time that goes by where it waits. Then whom it has asked.
    fn connect(
        &self,
        host: &str,
        waits: &[u64],
    ) -> (
        Result<straumr_proxy::Tunnel, straumr_proxy::ConnectError>,
        String,
    ) {
        let target = Target::new("x", host, 25).unwrap();
        let mut connect = Box::pin(self.connector.connect(&target));
        for millis in waits {
            assert!(block_on(poll_once(&mut connect)).is_none(), "{host}");
            self.clock.advance(Duration::from_millis(*millis));
        }
        let done = block_on(poll_once(&mut connect)).expect("it still waits");
        let asked = self.fake.dialled().join(" ");
        (done, asked.replace(".test:80", "").replace(":25", ""))
    }
    /// The same if it opens.
    fn asked(&self, host: &str, waits: &[u64]) -> String {
        let (done, asked) = self.connect(host, waits);
        done.unwrap();
        asked
    }
}
const HTTP: [&str; 2] = ["http://a.test", "http://b.test"];
const HALF: &[u64] = &[5000];

/// The proxy takes connections and does not answer for a target that the other one opens.
/// For that one alone the other goes first, until the proxy has answered for it or the
/// time is up.
#[test]
fn a_proxy_that_does_not_answer_for_a_target_goes_behind_for_it() {
    use Does::*;
    let two = Two::new(&HTTP, Mute, Open);
    assert_eq!(two.asked("o", HALF), "a b");
    assert_eq!(two.asked("o", &[]), "b");
    // Nobody knows whether it was the proxy.
    assert_eq!(two.asked("other", HALF), "a b");
    two.now(Open, Open);
    assert_eq!(two.asked("third", &[]), "a");
    assert_eq!(two.asked("o", &[]), "b");
    // The one that goes first fails, and so the other is asked and answers.
    two.now(Open, Fail);
    assert_eq!(two.asked("o", &[]), "b a");
    two.clock.advance(Duration::from_secs(300));
    two.now(Open, Open);
    assert_eq!(two.asked("other", &[]), "a");

    // An answer to somebody who asks it first is enough, and so is a failure of the other
    // one, although it does not answer then either.
    for answers in [true, false] {
        let two = Two::new(&HTTP, Mute, Open);
        assert_eq!(two.asked("o", HALF), "a b");
        if answers {
            two.now(Refuse, Open);
            let first = two.connector.clone().with_down_ttl(Duration::ZERO);
            let target = Target::new("x", "o", 25).unwrap();
            why(block_on(first.connect(&target)));
            assert_eq!(two.fake.dialled(), ["a.test:80"]);
        } else {
            two.now(Mute, Refuse);
            let (failed, asked) = two.connect("o", HALF);
            assert!(failed.is_err());
            assert_eq!(asked, "b a");
        }
        two.now(Open, Open);
        assert_eq!(two.asked("o", &[]), "a", "{answers}");
    }
}

/// Where a request could be forwarded, the proxies that do not forward are asked for a
/// tunnel all the same, and what they do is remembered. One that forwards has opened
/// nothing by being there.
#[test]
fn a_tunnel_is_one_also_where_others_forward() {
    use straumr_http::{Connector, Cutoff, Driver, OriginHost, Protocol};
    let tunnels = |url: &str| {
        let proxy = Proxy::parse(url).unwrap();
        Route::Proxy(proxy.with_header("X-Only", "connect").unwrap())
    };
    let forwards = |url: &str| Route::Proxy(Proxy::parse(url).unwrap());
    for (second, then) in [
        (tunnels(HTTP[1]), "b.test:80"),
        (forwards(HTTP[1]), "a.test:80"),
    ] {
        let two = Two::new(&HTTP, Does::Mute, Does::Open);
        let network = Arc::<Fake>::clone(&two.fake) as Arc<dyn Network>;
        let routes = Resolver::routes(vec![tunnels(HTTP[0]), second]);
        let connector = ProxyConnector::new_with_clock(routes, two.clock.handle());
        let connector = HttpConnector::new(connector.with_network(network)).forward_http();
        let connect = || {
            connector.connect(straumr_http::Target {
                origin: OriginHost::from_url("http://o.test/".parse().unwrap()).unwrap(),
                address: None,
                preferred_protocol: Protocol::Http1,
                context: straumr_http::DialContext::new(Default::default()),
                driver: Driver::Blocking,
                deadline: Cutoff::after(two.clock.handle(), Duration::from_secs(8)),
                requirement: straumr_http::RouteRequirement::Any,
            })
        };
        let mut first = connect();
        assert!(block_on(poll_once(&mut first)).is_none());
        two.clock.advance(Duration::from_secs(4));
        assert!(block_on(poll_once(&mut first)).unwrap().is_ok());
        assert_eq!(two.fake.dialled(), ["a.test:80", "b.test:80"]);
        two.now(Does::Open, Does::Open);
        assert!(block_on(poll_once(connect())).unwrap().is_ok());
        assert_eq!(two.fake.dialled(), [then]);
    }
}

/// Two attempts begin at almost the same time, and one waits for the other's turn with
/// the password. Then they were silent one after the other.
#[test]
fn a_turn_with_a_login_comes_before_the_wait_for_the_proxy() {
    use Does::*;
    for ms in [499, 500] {
        let mut two = Two::new(&["http://u:p@a.test", HTTP[1]], Silent, Open);
        two.connector = two.connector.with_timeout(Duration::from_secs(2));
        let target = origin();
        {
            let mut first = Box::pin(two.connector.connect(&target));
            assert!(block_on(poll_once(&mut first)).is_none());
            two.clock.advance(Duration::from_millis(ms));
            let mut second = Box::pin(two.connector.connect(&target));
            assert!(block_on(poll_once(&mut second)).is_none());
            assert_eq!(two.fake.dialled(), ["a.test:80"]);
            two.clock.advance(Duration::from_millis(1000 - ms));
            assert!(block_on(poll_once(&mut first)).unwrap().is_ok());
            assert_eq!(two.fake.dialled(), ["b.test:80"]);
            assert!(block_on(poll_once(&mut second)).is_none());
            assert_eq!(two.fake.dialled(), ["a.test:80"]);
            two.clock.advance(Duration::from_millis(ms));
            assert!(block_on(poll_once(&mut second)).unwrap().is_ok());
            assert_eq!(two.fake.dialled(), ["b.test:80"]);
        }
        // Only 1000 + ms of silence, both in the one-second class.
        two.now(Open, Open);
        if ms == 499 {
            assert_eq!(two.asked("o", &[]), "a");
            continue;
        }
        assert_eq!(two.asked("o", &[]), "b");
        // The next class still asks A. Its answer clears the shorter mark.
        let short = two.connector.clone();
        two.connector = short.clone().with_timeout(Duration::from_millis(2500));
        assert_eq!(two.asked("o", &[]), "a");
        two.connector = short;
        assert_eq!(two.asked("o", &[]), "a");
    }
}

#[test]
fn a_turn_spent_entirely_waiting_for_a_login_keeps_the_remaining_time() {
    use Does::*;
    let mut two = Two::new(&["http://u:p@a.test", HTTP[1]], Silent, Open);
    two.connector = two.connector.with_timeout(Duration::from_secs(2));
    let target = origin();
    let mut owner = Box::pin(two.connector.connect(&target));
    let mut waiting = Box::pin(two.connector.connect(&target));
    assert!(block_on(poll_once(&mut owner)).is_none());
    assert!(block_on(poll_once(&mut waiting)).is_none());
    two.clock.advance(Duration::from_secs(1));
    assert!(block_on(poll_once(&mut waiting)).is_none());
    assert_eq!(two.fake.dialled(), ["a.test:80"]);
    drop(owner);
    two.now(OpenLater(999), Open);
    assert!(block_on(poll_once(&mut waiting)).is_none());
    two.clock.advance(Duration::from_millis(999));
    assert!(block_on(poll_once(&mut waiting)).unwrap().is_ok());
    assert_eq!(two.fake.dialled(), ["a.test:80"]);
}

/// Then it can be the origin that is silent, or there was no time to answer in, or the
/// proxy has said something in its way.
#[test]
fn silence_for_a_target_needs_another_proxy_that_does_better() {
    use Does::*;
    let http = &HTTP[..];
    for (routes, a, b, waits) in [
        (http, Mute, Mute, &[5000, 5000][..]),
        (http, Mute, Refuse, HALF),
        // The one that hangs up leaves the rest of the time to the first.
        (http, Mute, Close, &[5000, 5000]),
        // It was asked for the target later than the other one, and was not silent for
        // longer than that one took.
        (http, MuteLater(5500), OpenLater(1000), &[5000, 500, 500]),
        (http, MuteLater(6000), OpenLater(2000), &[5000, 1000, 1000]),
        (http, Close, Open, &[]),
        (http, CloseLater, Open, &[]),
        (&["http://a.test", "direct"], Mute, Open, HALF),
    ] {
        let two = Two::new(routes, a, b);
        drop(two.connect("o", waits));
        two.now(Open, Open);
        assert_eq!(two.asked("o", &[]), "a", "{routes:?} {waits:?}");
    }
    // The same if it was. The time that the other one took is a part of its silence.
    for (a, waits) in [
        (Mute, &[5000, 1000][..]),
        (MuteLater(4500), &[4500, 500, 1000]),
    ] {
        let two = Two::new(http, a, OpenLater(1000));
        assert_eq!(two.asked("o", waits), "a b");
        two.now(Open, Open);
        assert_eq!(two.asked("o", &[]), "b");
    }
}

/// So many milliseconds for all of the routes.
fn limited(routes: &[&str], a: Does, b: Does, millis: u64) -> Two {
    let mut two = Two::new(routes, a, b);
    two.connector = (two.connector).with_timeout(Duration::from_millis(millis));
    two
}
fn is_proxy(route: &RouteTaken, url: &str) -> bool {
    *route == RouteTaken::Proxy(Proxy::parse(url).unwrap().address())
}

/// A proxy that needs more than its part of the time gets there, whether or not something is
/// known of the other one. That one is asked meanwhile, as it can be back.
#[test]
fn a_slow_proxy_is_not_cut_short_for_another() {
    use Does::*;
    let two = limited(&HTTP, Fail, OpenLater(1200), 2000);
    assert_eq!(two.asked("o", &[1200]), "a b");
    // The first is down now, and comes second.
    for a in [Fail, Silent, Hang, Mute] {
        two.now(a, OpenLater(1200));
        let (done, asked) = two.connect("o", if a == Hang { &[1000] } else { &[1000, 200] });
        assert_eq!(asked, "b a");
        if a == Hang {
            // It has used up all of the time, also for the slow one.
            assert!(done.is_err());
            continue;
        }
        let tunnel = done.unwrap();
        assert!(is_proxy(tunnel.route(), HTTP[1]));
        // One that was still asked has not failed.
        assert_eq!(tunnel.earlier().len(), usize::from(a == Fail));
    }
    let two = limited(&HTTP, Fail, OpenLater(1200), 2000);
    two.asked("o", &[1200]);
    two.now(OpenLater(100), Silent);
    let (done, asked) = two.connect("o", &[1000, 100]);
    let tunnel = done.unwrap();
    assert!(is_proxy(tunnel.route(), HTTP[0]) && asked == "b a");
    assert!(matches!(
        tunnel.earlier()[0].error,
        Error::Timeout {
            shared_out: true,
            ..
        }
    ));

    // Nothing is known of either, and both are slow.
    let two = limited(&HTTP, OpenLater(1200), OpenLater(1200), 2000);
    for _ in 0..3 {
        let (done, asked) = two.connect("o", &[1000, 200]);
        let tunnel = done.unwrap();
        assert!(is_proxy(tunnel.route(), HTTP[0]) && tunnel.earlier().is_empty());
        assert_eq!(asked, "a b");
    }
}

/// A proxy that was passed over has its turn, whether or not that had begun when the one
/// before it refused. The refusal is what is told if it does not open.
#[test]
fn a_refusal_does_not_stop_a_proxy_that_was_passed_over() {
    use Does::*;
    for (refusal, waits) in [(990, &[990, 100][..]), (1010, &[1000, 10, 90])] {
        let two = limited(&HTTP, Fail, Open, 2000);
        two.asked("o", &[]);
        two.now(OpenLater(100), RefuseLater(refusal));
        let (done, asked) = two.connect("o", waits);
        assert_eq!(asked, "b a", "{refusal}");
        let tunnel = done.unwrap();
        assert!(is_proxy(tunnel.route(), HTTP[0]));
        let [refused] = tunnel.earlier() else {
            panic!("{:?}", tunnel.earlier());
        };
        assert!(matches!(refused.error, Error::AuthenticationRequired));
    }
    // Half of the 990 that are left when it is refused.
    // It can be over in the poll in which the other one opens.
    for (a, last) in [
        (OpenLater(500), 495),
        (OpenLater(500), 600),
        (OpenSlipping(500), 490),
    ] {
        let two = limited(&HTTP, Fail, Open, 2000);
        two.asked("o", &[]);
        two.now(a, RefuseLater(1010));
        let (done, asked) = two.connect("o", &[1000, 10, last]);
        assert_eq!(asked, "b a");
        let error = done.unwrap_err();
        assert!(matches!(error.error(), Error::AuthenticationRequired));
        let [other] = error.others() else {
            panic!("{error:?}");
        };
        assert!(is_proxy(&other.route, HTTP[0]));
        assert!(matches!(
            other.error,
            Error::Timeout {
                shared_out: true,
                ..
            }
        ));
    }
}

/// A proxy that is given up because of a refusal was silent for as long as it had, and not
/// until somebody came to see.
#[test]
fn silence_after_a_refusal_ends_with_the_time_for_it() {
    use Does::*;
    for (a, last) in [(Silent, 1590), (HangLater(1000), 990)] {
        let two = limited(&HTTP, Fail, Open, 4000);
        two.asked("o", &[]);
        // What is held against it is over before this ends.
        two.clock.advance(Duration::from_secs(297));
        two.now(a, RefuseLater(2010));
        let (done, asked) = two.connect("o", &[2000, 10, last]);
        let error = done.unwrap_err();
        assert!(matches!(error.error(), Error::AuthenticationRequired) && asked == "b a");
        assert!(matches!(
            error.others()[0].error,
            Error::Timeout {
                shared_out: true,
                ..
            }
        ));
        two.now(Open, Open);
        assert_eq!(two.asked("o", &[]), "a");
    }
}

/// The time for a proxy that was passed over runs out on this side. Then the next one is not
/// asked, and the refusal is what is told, whatever becomes of that wait after the time.
#[test]
fn a_wait_here_after_a_refusal_ends_the_search() {
    use Does::*;
    const C: &str = "http://c.test";
    for dialled_late in [false, true] {
        let two = limited(&[HTTP[0], HTTP[1], C], Fail, Fail, 6000);
        assert!(two.connect("o", &[2100]).0.is_err());
        two.now(Queued, Open);
        let target = Target::new("x", "o", 25).unwrap();
        two.fake.dialled();
        let mut connect = Box::pin(two.connector.connect(&target));
        // The refusal comes after 2100, and leaves a third of the 3900 after that.
        for wait in [2000, 100] {
            assert!(block_on(poll_once(&mut connect)).is_none());
            two.clock.advance(Duration::from_millis(wait));
        }
        assert!(block_on(poll_once(&mut connect)).is_none());
        two.clock.slip(Duration::from_millis(1400));
        if dialled_late {
            two.queued.lock().unwrap()[0].trying(true).unwrap();
        }
        two.clock.advance(Duration::from_millis(100));
        let error = block_on(poll_once(&mut connect)).unwrap().unwrap_err();
        assert!(matches!(error.error(), Error::AuthenticationRequired));
        assert!(is_proxy(error.route().unwrap(), C) && error.others().len() == 1);
        assert_eq!(two.fake.dialled(), ["c.test:80", "a.test:80"]);
    }
}

/// A refusal also ends the wait for a proxy behind it. One that had its turn was silent, and
/// one that had not is left alone.
#[test]
fn a_late_refusal_settles_the_proxies_behind_it() {
    use Does::*;
    let two = limited(
        &[HTTP[0], HTTP[1], "http://c.test"],
        RefuseLater(4100),
        Silent,
        6000,
    );
    let (done, asked) = two.connect("o", &[2000, 2000, 100]);
    let error = done.unwrap_err();
    assert_eq!(asked, "a b c");
    assert!(is_proxy(error.route().unwrap(), HTTP[0]));
    let [other] = error.others() else {
        panic!("{error:?}");
    };
    assert!(is_proxy(&other.route, HTTP[1]));
    two.now(Fail, Open);
    assert_eq!(two.asked("o", &[2100]), "a c b");
}

/// A proxy whose turn is over can still answer. The beginning of an answer stops nobody. A
/// refusal ends the search for those behind it, unless one of them has opened.
#[test]
fn what_a_proxy_says_after_its_turn() {
    use Does::*;
    let two = limited(&HTTP, StallLater(2050), OpenLater(100), 4000);
    let (done, asked) = two.connect("o", &[2000, 50, 50]);
    assert!(is_proxy(done.unwrap().route(), HTTP[1]) && asked == "a b");
    // It has answered, so nothing is held against it.
    two.now(Open, Open);
    assert_eq!(two.asked("o", &[]), "a");
    assert_eq!(two.asked("other", &[]), "a");
    // Not what the same one did not say for the route before, either.
    let routes = [HTTP[0], HTTP[0], HTTP[1]];
    let two = limited(&routes, Mute, OpenLater(100), 3000);
    let target = Target::new("x", "o", 25).unwrap();
    let mut connect = Box::pin(two.connector.connect(&target));
    for wait in [1000, 1000, 50, 50] {
        assert!(block_on(poll_once(&mut connect)).is_none());
        two.clock.advance(Duration::from_millis(wait));
        two.now(StallLater(1050), OpenLater(100));
    }
    let tunnel = block_on(poll_once(&mut connect)).unwrap().unwrap();
    assert!(is_proxy(tunnel.route(), HTTP[1]) && tunnel.earlier().len() == 2);
    assert_eq!(two.fake.dialled(), ["a.test:80", "a.test:80", "b.test:80"]);
    two.now(Open, Open);
    assert_eq!(two.asked("o", &[]), "a");

    let two = limited(&HTTP, RefuseLater(1050), OpenLater(100), 2000);
    let (done, asked) = two.connect("o", &[1000, 50]);
    let error = done.unwrap_err();
    assert_eq!(asked, "a b");
    assert!(matches!(error.error(), Error::AuthenticationRequired));
    // The other one had not failed.
    assert!(is_proxy(error.route().unwrap(), HTTP[0]) && error.others().is_empty());

    // It answers in its turn, and then it has all of the time and nobody else begins.
    let two = limited(&HTTP, StallLater(900), Open, 2000);
    let (done, asked) = two.connect("o", &[900, 100, 1000]);
    assert!(matches!(
        why(done),
        Error::Timeout {
            shared_out: false,
            ..
        }
    ));
    assert_eq!(asked, "a");
}

/// Two routes through one proxy with the same login, and the second does not wait for the
/// first to let go of it.
#[test]
fn a_proxy_is_not_asked_twice_at_once() {
    use Does::*;
    const P: &str = "http://u:p@a.test";
    // While nobody answers its address no password goes out.
    let two = limited(&[P, P, HTTP[1]], Silent, Open, 3000);
    let (done, asked) = two.connect("o", &[1000, 1000]);
    assert_eq!(asked, "a a b");
    let tunnel = done.unwrap();
    assert!(is_proxy(tunnel.route(), HTTP[1]));
    assert_eq!(tunnel.earlier().len(), 2);
    // It has had the password, and owes a verdict. The wait before that goes out again is
    // on this side, so nobody comes after it.
    let two = limited(&[P, P, HTTP[1]], Mute, Open, 3000);
    let (done, asked) = two.connect("o", &[1000, 1000, 1000]);
    assert!(matches!(why(done), Error::Timeout { .. }));
    assert_eq!(asked, "a");
}

/// Failures are told in the order in which the routes were asked, whichever ended first.
/// The clock can also pass by the end of a turn, or that of everything.
#[test]
fn the_order_and_the_time_of_failures() {
    use Does::*;
    let two = limited(&HTTP, Silent, Fail, 2000);
    let (done, asked) = two.connect("o", &[1000, 1000]);
    assert_eq!(asked, "a b");
    let error = done.unwrap_err();
    assert!(is_proxy(error.route().unwrap(), HTTP[1]));
    assert!(matches!(error.error(), Error::Dial { .. }));
    let [first] = error.others() else {
        panic!("{error:?}");
    };
    assert!(is_proxy(&first.route, HTTP[0]));
    // All of the time was over, and not its part alone.
    assert!(matches!(
        first.error,
        Error::Timeout {
            shared_out: false,
            ..
        }
    ));

    // They end as b, c, a.
    let routes = [HTTP[0], HTTP[1], "http://b.test:81"];
    let two = limited(&routes, Silent, Fail, 3000);
    let (done, asked) = two.connect("o", &[1000, 2000]);
    assert_eq!(asked, "a b b.test:81");
    let error = done.unwrap_err();
    assert!(is_proxy(error.route().unwrap(), routes[2]));
    let others: Vec<_> = error.others().iter().map(|other| &other.route).collect();
    assert!(others.len() == 2 && is_proxy(others[0], HTTP[0]) && is_proxy(others[1], HTTP[1]));

    let two = limited(&HTTP, Silent, Open, 2000);
    assert_eq!(two.asked("o", &[1900]), "a b");
    let two = limited(&HTTP, Silent, Open, 2000);
    let (done, asked) = two.connect("o", &[60_000]);
    let error = done.unwrap_err();
    assert!(asked == "a" && error.route().is_none() && error.others().len() == 1);
    assert!(matches!(
        error.error(),
        Error::Timeout {
            step: straumr_proxy::ConnectStep::Routes,
            shared_out: false,
            ..
        }
    ));
}

/// The greeting of SOCKS 5 is the same for every target, so silence is about the proxy, and
/// so is a connection that it closes.
#[test]
fn a_socks_proxy_that_does_not_greet_is_down() {
    use Does::*;
    // Addresses, since the schemes without a letter look a name up here.
    let targets = ["192.0.2.1", "192.0.2.2"];
    let new = |scheme, does| Two::new(&[&format!("{scheme}://a.test"), HTTP[1]], does, Open);
    for scheme in ["socks5", "socks5h", "socks4", "socks4a"] {
        for (does, waits) in [(Mute, HALF), (Close, &[][..])] {
            let two = new(scheme, does);
            assert_eq!(two.asked(targets[0], waits), "a.test:1080 b");
            let (waits, asked) = if scheme.starts_with("socks5") {
                (&[][..], "b")
            } else {
                // It was asked for a target at once.
                (waits, "a.test:1080 b")
            };
            assert_eq!(two.asked(targets[1], waits), asked, "{scheme}");
        }
    }
    // Under a short limit of the connector's own it takes two of them, although the proxy
    // has accepted a connection in between. For whoever has more time it is not down.
    let mut two = new("socks5h", Mute);
    let ten = two.connector.clone();
    two.connector = ten.clone().with_timeout(Duration::from_secs(2));
    assert_eq!(two.asked("o", &[1000]), "a.test:1080 b");
    assert_eq!(two.asked("other", &[1000]), "a.test:1080 b");
    assert_eq!(two.asked("third", &[]), "b");
    two.connector = ten;
    assert_eq!(two.asked("third", HALF), "a.test:1080 b");
}

/// A proxy that was put behind another one, for what is remembered of it, still has its
/// turn if that one refuses. Whoever comes after the refusal has none, as ever.
#[test]
fn a_refusal_leaves_the_proxies_that_were_passed_over() {
    use Does::*;
    const ROUTES: [&str; 3] = [HTTP[0], HTTP[1], "direct"];
    let two = Two::new(&ROUTES, Fail, Open);
    assert_eq!(two.asked("o", &[]), "a b");
    two.now(Open, Refuse);
    let (tunnel, asked) = two.connect("o", &[]);
    let tunnel = tunnel.unwrap();
    assert_eq!(asked, "b a");
    let is = |route: &RouteTaken, url: &str| {
        *route == RouteTaken::Proxy(Proxy::parse(url).unwrap().address())
    };
    assert!(is(tunnel.route(), HTTP[0]));
    let [refused] = tunnel.earlier() else {
        panic!("{:?}", tunnel.earlier());
    };
    assert!(is(&refused.route, HTTP[1]));
    assert!(matches!(refused.error, Error::Refused { .. }));
    // It has answered, and is the first again. Then its own refusal ends the search.
    two.now(Refuse, Open);
    let (refused, asked) = two.connect("o", &[]);
    assert!(refused.is_err());
    assert_eq!(asked, "a");

    // It does not make up for the refusal, which is what is told then, also if all of the
    // time is gone.
    for (does, waits) in [(Fail, &[][..]), (Mute, &[3334]), (Hang, &[])] {
        let two = Two::new(&ROUTES, Fail, Open);
        two.asked("o", &[]);
        two.now(does, Refuse);
        let (error, asked) = two.connect("o", waits);
        let error = error.unwrap_err();
        assert_eq!(asked, "b a");
        assert!(matches!(error.error(), Error::Refused { .. }), "{error:?}");
        assert!(is(error.route().unwrap(), HTTP[1]));
        let [other] = error.others() else {
            panic!("{error:?}");
        };
        assert!(is(&other.route, HTTP[0]));
    }

    // Two were passed over. The first of them to answer decides, or the lack of time.
    let three = [HTTP[0], "http://a.test:81", HTTP[1], "direct"];
    for (does, asked_then) in [(Refuse, "b a"), (Fail, "b a a.test:81"), (Hang, "b a")] {
        let two = Two::new(&three, Fail, Open);
        assert_eq!(two.asked("o", &[]), "a a.test:81 b");
        two.now(does, Refuse);
        let (error, asked) = two.connect("o", &[]);
        assert_eq!(asked, asked_then);
        let error = error.unwrap_err();
        assert!(matches!(error.error(), Error::Refused { .. }), "{error:?}");
        let decided = if does == Refuse { HTTP[0] } else { HTTP[1] };
        assert!(is(error.route().unwrap(), decided), "{error:?}");
    }
}

/// An address that it is too late for is not tried, and what was waited for before is what
/// the time ran out on: one of several addresses, which says nothing about the proxy.
#[test]
fn no_address_is_tried_too_late() {
    let clock = HandClock::new();
    let refused = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&refused);
    let fake = Fake::new(move |ask| {
        let count = Arc::clone(&count);
        Box::pin(async move {
            ask.trying(false)?;
            std::future::poll_fn(|_| match ask.cutoff().expired() {
                true => Poll::Ready(()),
                false => Poll::Pending,
            })
            .await;
            assert!(matches!(ask.trying(true), Err(DialError::Expired)));
            count.fetch_add(1, SeqCst);
            Err(DialError::Expired)
        })
    });
    let routes = HTTP.map(|p| Route::Proxy(Proxy::parse(p).unwrap()));
    let c = ProxyConnector::new_with_clock(Resolver::routes(routes.to_vec()), clock.handle())
        .with_timeout(Duration::from_secs(10))
        .with_network(Arc::<Fake>::clone(&fake) as Arc<dyn Network>);
    let target = origin();
    for _ in 0..2 {
        let mut connect = Box::pin(c.connect(&target));
        for seconds in [5, 5] {
            assert!(block_on(poll_once(&mut connect)).is_none());
            clock.advance(Duration::from_secs(seconds));
        }
        let error = why(block_on(poll_once(&mut connect)).unwrap());
        assert!(matches!(error, Error::Timeout { .. }), "{error:?}");
        assert_eq!(fake.dialled(), ["a.test:80", "b.test:80"]);
    }
    assert_eq!(refused.load(SeqCst), 4);
}

/// A network that says the time is up while there is some has failed in a way of its own.
#[test]
fn time_that_is_left_has_not_run_out() {
    let fake = Fake::new(|ask| {
        ask.trying(true).unwrap();
        fails(DialError::Expired)
    });
    let c = through(&["http://a.test", "http://b.test"], &fake);
    assert!(matches!(
        why(block_on(c.connect(&origin()))),
        Error::Dial {
            target: DialTarget::Proxy,
            step: DialStep::Connect,
            source: DialError::Local(_)
        }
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
    assert!(matches!(&error, Error::Io(e) if e.kind() == ConnectionAborted));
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
                Error::Unsupported(UnsupportedFeature::BlockingStream)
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
            Error::AuthenticationRejected { remembered: false }
        ));
        assert_eq!(fake.dialled(), ["a.test:80", "b.test:80"]);
        assert!(block_on(c.clone().check(&origin())).is_ok());
        assert!(matches!(
            why(block_on(c.clone().connect(&origin()))),
            Error::AuthenticationRejected { remembered: true }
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
        Box::pin(async { Ok(NetworkStream::new(stream)) })
    });
    let clock = HandClock::new();
    let second = Duration::from_secs(1);
    let route = Route::Proxy(Proxy::parse("https://localhost").unwrap());
    let c = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
        .with_timeout(second)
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
    type Answer = fn() -> Result<Vec<std::net::SocketAddr>, DialError>;
    struct Says(Answer, Arc<Mutex<Vec<String>>>);
    impl straumr_http::Resolver for Says {
        fn resolve(&self, host: &str, _: u16) -> straumr_http::Resolve {
            self.1.lock().unwrap().push(host.to_owned());
            let answer = if host == "a.test" {
                (self.0)()
            } else {
                Err(DialError::Local(io::ErrorKind::Other.into()))
            };
            Box::pin(async { answer })
        }
    }
    let (both, first) = (&["a.test", "b.test"][..], &["a.test"][..]);
    let turned = &["b.test", "a.test"][..];
    for (answer, asked, again) in [
        (
            (|| Err(DialError::Local(io::ErrorKind::Other.into()))) as Answer,
            first,
            first,
        ),
        (
            || Err(DialError::NoRoute(io::ErrorKind::NetworkDown.into())),
            both,
            both,
        ),
        // The proxy is down, and so the other one comes first, and fails on this side.
        (|| Ok(Vec::new()), both, turned),
        (|| Err(DialError::Expired), both, turned),
        (
            || Err(DialError::Silent(io::ErrorKind::TimedOut.into())),
            both,
            turned,
        ),
    ] {
        let routes = ["http://a.test", "http://b.test"].map(|p| Proxy::parse(p).unwrap());
        let routes = Resolver::routes(routes.map(Route::Proxy).into());
        let log = Arc::default();
        let c = BlockingClient::new(Config {
            connector: Arc::new(HttpConnector::new(ProxyConnector::new(routes))),
            resolver: Some(Arc::new(Says(answer, Arc::clone(&log)))),
            ..Config::default()
        });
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
            Box::pin(async move {
                assert!(ask.needs_socket());
                futures_lite::future::yield_now().await;
                SystemNetwork.connect(ask.clone()).await
            })
        }
    }
    let at = support::greeter();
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
            source: DialError::Local(_),
            ..
        }
    ));
}
