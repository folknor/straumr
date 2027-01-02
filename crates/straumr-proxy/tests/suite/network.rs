//! The connector over a network of the caller's. Only the last test has sockets.
#![cfg(feature = "http-connector")]

pub(crate) use futures_lite::{
    AsyncRead, AsyncWrite,
    future::{block_on, poll_once},
};
pub(crate) use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
pub(crate) use straumr_dial::socket::DialError;
pub(crate) use straumr_http::{BlockingClient, Config, ConnectStage, ErrorKind, Request};
pub(crate) use straumr_proxy::{
    Dial, DialStep, DialTarget, Dialling, Found, HttpConnector, Looking, Lookup, Network,
    NetworkStream, Proxy, ProxyConnector, Resolver, Route, RouteError as Error, RouteTaken,
    SystemNetwork, Target,
};
pub(crate) use straumr_test_support::HandClock;

pub(crate) const OPEN: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
pub(crate) const REFUSED: &[u8] = b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=p\r\n\
    X-Why: this\r\nContent-Length: 4\r\n\r\npage";

pub(crate) type Heard = Arc<Mutex<Vec<u8>>>;

pub(crate) enum AfterReply {
    Close,
    Stall,
    /// Hold EOF until the sender goes away.
    #[cfg(feature = "tokio")]
    Wait(Pin<Box<async_channel::Receiver<()>>>),
}

/// A peer that answers once it has heard a whole head, or `takes` bytes.
pub(crate) struct Peer {
    pub(crate) heard: Heard,
    pub(crate) takes: usize,
    /// It takes nothing and says nothing.
    pub(crate) full: bool,
    /// It takes everything and says nothing.
    pub(crate) mute: bool,
    /// It has hung up.
    pub(crate) gone: bool,
    pub(crate) reply: io::Cursor<Vec<u8>>,
    pub(crate) after: AfterReply,
    /// What reads fail with first.
    pub(crate) trouble: Vec<io::ErrorKind>,
    pub(crate) reader: Option<Waker>,
}
impl Peer {
    pub(crate) fn new(reply: &[u8]) -> Self {
        Self {
            heard: Heard::default(),
            takes: usize::MAX,
            full: false,
            mute: false,
            gone: false,
            reply: io::Cursor::new(reply.to_vec()),
            after: AfterReply::Close,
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
            Ok(0) => match &mut self.after {
                AfterReply::Close => Poll::Ready(Ok(0)),
                AfterReply::Stall => Poll::Pending,
                #[cfg(feature = "tokio")]
                AfterReply::Wait(gate) => {
                    use futures_lite::Stream;
                    gate.as_mut().poll_next(cx).map(|_| Ok(0))
                }
            },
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

pub(crate) use crate::scripted::Fake;
impl Fake {
    /// Every connection is to such a peer. What they hear is in one place.
    pub(crate) fn peers(make: impl Fn() -> Peer + Send + Sync + 'static) -> (Arc<Self>, Heard) {
        let heard = Heard::default();
        let log = Arc::clone(&heard);
        let fake = Self::new(move |_| {
            log.lock().unwrap().clear();
            let heard = Arc::clone(&log);
            open(Peer { heard, ..make() })
        });
        (fake, heard)
    }
}
pub(crate) fn open(peer: Peer) -> Dialling {
    Dialling::local(async { Ok(NetworkStream::new(peer)) })
}
pub(crate) fn fails(error: DialError) -> Dialling {
    Dialling::local(async { Err(error) })
}
pub(crate) fn through(proxies: &[&str], network: &Arc<Fake>) -> ProxyConnector {
    let routes = proxies.iter().map(|p| match *p {
        "direct" => Route::Direct,
        p => Route::Proxy(Proxy::parse(p).unwrap()),
    });
    let network: Arc<dyn Network> = Arc::<Fake>::clone(network);
    ProxyConnector::new(Resolver::routes(routes.collect())).with_network(network)
}
pub(crate) fn origin() -> Target {
    Target::new("x", "o.test", 25).unwrap()
}
pub(crate) fn why<T>(result: Result<T, straumr_proxy::ConnectError>) -> Error {
    match result {
        Ok(_) => panic!("it connected"),
        Err(e) => match e.into_error() {
            straumr_proxy::ConnectFailure::Route(f) => f.error,
            other => panic!("{other:?}"),
        },
    }
}
pub(crate) fn client(connector: HttpConnector) -> BlockingClient {
    BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(connector)),
        ..Config::default()
    })
    .unwrap()
}
pub(crate) fn get(url: &str) -> Request {
    Request::get(url).build().unwrap()
}

#[track_caller]
pub(crate) fn own<'a>(error: &'a (dyn std::error::Error + 'static)) -> &'a Error {
    let source = error.source();
    source
        .and_then(|cause| cause.downcast_ref::<straumr_proxy::ConnectError>())
        .and_then(straumr_proxy::ConnectError::route_error)
        .unwrap_or_else(|| {
            if let Some(http) = error.downcast_ref::<straumr_http::Error>() {
                panic!(
                    "missing route error for {:?} at {:?}: {http:?}, source {source:?}",
                    http.kind(),
                    http.connect_stage()
                );
            }
            if let Some(dial) = error.downcast_ref::<straumr_dial::ConnectError>() {
                panic!(
                    "missing route error for {:?} at {:?}: {dial:?}, source {source:?}",
                    dial.kind(),
                    dial.stage()
                );
            }
            panic!("missing route error for {error:?}, source {source:?}");
        })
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
            connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(
                ProxyConnector::new(routes),
            ))),
            dial: straumr_dial::DialOptions {
                resolver: Some(straumr_base::Shared::new(Arc::new(Says(
                    answer,
                    Arc::clone(&log),
                )))),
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
    let greeter = straumr_test_proxy::greeter();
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
