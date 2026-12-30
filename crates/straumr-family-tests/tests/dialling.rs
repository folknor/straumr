//! What a client or a WebSocket dialer is told of names and addresses holds whichever
//! connector it has: the resolver, the pool that lookups wait for, and the time between two addresses.
use std::{
    io::{Read, Write},
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};
use straumr_http::{
    BlockingClient, Clock, Config, ConnectStage, Connector, Direct, ErrorKind, Request, Resolve,
    Sleep, SystemClock, TlsPolicy,
    socket::{DialContext, DialOptions, DialWait, DialWaitObserver, DnsPool},
};
use straumr_proxy::{HttpConnector, Proxy, ProxyConnector, Resolver, Route};
use straumr_ws as ws;

#[expect(dead_code, reason = "the tunnel is for the other tests")]
mod common;
use common::{Served, serve};
use straumr_test_support::patience;

/// Longer than any other time there is here.
const DELAY: Duration = Duration::from_secs(3 * 3600);

/// Knows every name, and keeps those it was asked for. Everybody is at two addresses, or
/// there would be no time between them.
#[derive(Default)]
struct Known(Mutex<Vec<String>>);
impl straumr_http::Resolver for Known {
    fn resolve(&self, host: &str, port: u16) -> Resolve {
        self.0.lock().unwrap().push(host.to_owned());
        // Repeated addresses are coalesced before scheduling the race.
        let list = vec![
            SocketAddr::from(([127, 0, 0, 1], port)),
            SocketAddr::from(([127, 0, 0, 2], port)),
        ];
        Box::pin(async move { Ok(list) })
    }
}

/// Keeps how far ahead the timers are.
#[derive(Default)]
struct Timers(Mutex<Vec<Duration>>);
// own clock: the time is the system's, and only what is slept for is kept.
impl Clock for Timers {
    fn base(&self) -> straumr_time::TimeBase {
        static ID: std::sync::LazyLock<straumr_time::Timeline> =
            std::sync::LazyLock::new(straumr_time::Timeline::unique);
        straumr_time::TimeBase::Independent(*ID)
    }
    fn now(&self) -> Instant {
        SystemClock.now()
    }
    fn sleep_until(&self, at: Instant) -> Sleep {
        let ahead = at.saturating_duration_since(self.now());
        self.0.lock().unwrap().push(ahead);
        SystemClock.sleep_until(at)
    }
}

/// A connector, whose names it looks up, and what the peer at the first of them hears
/// first, from a request and from a WebSocket, which is always tunnelled.
struct Way {
    name: &'static str,
    connector: Arc<dyn Connector>,
    looked_up: &'static [&'static str],
    request: String,
    websocket: String,
}

/// The peer is the origin, or the proxy in front of it.
fn ways(peer: SocketAddr) -> Vec<Way> {
    let port = peer.port();
    let through = |route| HttpConnector::new(ProxyConnector::new(Resolver::routes(vec![route])));
    let proxy = |scheme| {
        let url = format!("{scheme}://proxy.test:{port}");
        through(Route::Proxy(Proxy::parse(&url).unwrap()))
    };
    let get = || "GET / HTTP/1.1".to_owned();
    // The proxy hears the name of the origin, which nobody has looked up here.
    let tunnel = || format!("CONNECT origin.test:{port} HTTP/1.1");
    vec![
        Way {
            name: "direct",
            connector: Arc::new(Direct(TlsPolicy::default())),
            looked_up: &["origin.test"],
            request: get(),
            websocket: get(),
        },
        Way {
            name: "no proxy",
            connector: Arc::new(through(Route::Direct)),
            looked_up: &["origin.test"],
            request: get(),
            websocket: get(),
        },
        Way {
            name: "tunnel",
            connector: Arc::new(proxy("http")),
            looked_up: &["proxy.test"],
            request: tunnel(),
            websocket: tunnel(),
        },
        Way {
            name: "forwarded",
            connector: Arc::new(proxy("http").forward_http()),
            looked_up: &["proxy.test"],
            request: format!("GET http://origin.test:{port}/ HTTP/1.1"),
            websocket: tunnel(),
        },
        Way {
            // This one takes addresses only, so the origin is looked up here too.
            name: "socks5",
            connector: Arc::new(proxy("socks5")),
            looked_up: &["origin.test", "proxy.test"],
            request: SOCKS.to_owned(),
            websocket: SOCKS.to_owned(),
        },
    ]
}

/// To whom the SOCKS proxy is asked to connect.
const SOCKS: &str = "127.0.0.1 by SOCKS";
/// Greeting and request, and the answers to both.
fn socks(stream: &mut (impl Read + Write)) -> std::io::Result<u16> {
    let (mut greeting, mut request) = ([0; 2], [0; 10]);
    stream.read_exact(&mut greeting)?;
    stream.read_exact(&mut vec![0; greeting[1].into()])?;
    stream.write_all(&[5, 0])?;
    stream.read_exact(&mut request)?;
    assert_eq!(request[..8], [5, 1, 0, 1, 127, 0, 0, 1]);
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    Ok(u16::from_be_bytes([request[8], request[9]]))
}

fn head(stream: &mut impl Read) -> String {
    String::from_utf8(straumr_test_support::head_so_far(stream)).unwrap()
}

/// An origin and a proxy in one, that keeps the first line of each connection.
fn peer(count: usize) -> (SocketAddr, Arc<Mutex<Vec<String>>>, Served) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&lines);
    let (address, task) = serve(count, move |mut socket| {
        let mut first = [0];
        socket.peek(&mut first)?;
        let is_socks = first == [5];
        if is_socks {
            assert_eq!(socks(&mut socket)?, socket.local_addr()?.port());
        }
        let mut asked = head(&mut socket);
        let line = asked.lines().next().unwrap_or_default();
        let line = if is_socks { SOCKS } else { line };
        log.lock().unwrap().push(line.to_owned());
        if asked.starts_with("CONNECT ") {
            socket.write_all(b"HTTP/1.1 200 Open\r\n\r\n")?;
            asked = head(&mut socket);
        }
        assert!(asked.starts_with("GET "), "{asked}");
        // No answer that a WebSocket wants, but it is there to say so.
        socket.write_all(b"HTTP/1.1 204 Empty\r\nConnection: close\r\n\r\n")
    });
    (address, lines, task)
}

#[test]
fn resolver_endpoints_change_only_the_local_dial() {
    struct Endpoint(SocketAddr);
    impl straumr_http::Resolver for Endpoint {
        fn resolve(&self, _: &str, _: u16) -> Resolve {
            let address = self.0;
            Box::pin(async move { Ok(vec![address]) })
        }
    }
    let (address, task) = serve(3, |mut socket| {
        let mut first = [0];
        socket.peek(&mut first)?;
        if first == [5] {
            assert_eq!(socks(&mut socket)?, 81);
        }
        assert!(
            head(&mut socket)
                .lines()
                .any(|line| line.eq_ignore_ascii_case("host: origin.test:81"))
        );
        socket.write_all(b"HTTP/1.1 204 Empty\r\nConnection: close\r\n\r\n")
    });
    let proxy = Proxy::parse("socks5://proxy.test:1080").unwrap();
    let through = |route| HttpConnector::new(ProxyConnector::new(Resolver::routes(vec![route])));
    let connectors: [Arc<dyn Connector>; 3] = [
        Arc::new(Direct(TlsPolicy::default())),
        Arc::new(through(Route::Direct)),
        Arc::new(through(Route::Proxy(proxy))),
    ];
    for connector in connectors {
        let client = BlockingClient::try_new(Config {
            connector,
            dial: DialOptions {
                resolver: Some(Arc::new(Endpoint(address))),
                ..Default::default()
            },
            total_timeout: straumr_time::Timeout::After(patience()),
            ..Config::default()
        })
        .unwrap();
        assert_eq!(
            client
                .send(Request::get("http://origin.test:81/").unwrap())
                .unwrap()
                .status,
            204
        );
    }
    task.finish().unwrap();
}

#[test]
fn every_connector_asks_the_clients_resolver_and_keeps_its_delay() {
    let (address, lines, task) = peer(10);
    for way in ways(address) {
        for websocket in [false, true] {
            let (known, timers) = (Arc::<Known>::default(), Arc::<Timers>::default());
            let connector = Arc::clone(&way.connector);
            let first_line = if websocket {
                let dialer = ws::Dialer::new()
                    .with_connector(connector)
                    .with_resolver(Arc::<Known>::clone(&known))
                    .with_attempt_delay(straumr_time::Timeout::After(DELAY))
                    .with_clock(Arc::<Timers>::clone(&timers))
                    .with_timeout(straumr_time::Timeout::After(patience()));
                let url = format!("ws://origin.test:{}/", address.port());
                let request = ws::ClientHandshake::template();
                let refused = ws::blocking::dial(&url, &request, &dialer).unwrap_err();
                let refused = match refused.reason {
                    ws::DialError::Refused(refused) => refused,
                    other => panic!("{}: {other:?}", way.name),
                };
                assert_eq!(refused.status(), 204, "{}", way.name);
                &way.websocket
            } else {
                let mut config = Config {
                    connector,
                    dial: straumr_http::DialOptions {
                        resolver: Some(Arc::<Known>::clone(&known)),
                        ..Default::default()
                    },
                    clock: Some(Arc::<Timers>::clone(&timers)),
                    total_timeout: straumr_time::Timeout::After(patience()),
                    idle_pool: None,
                    ..Config::default()
                };
                config.dial.attempt_delay = straumr_time::Timeout::After(DELAY);
                let url = format!("http://origin.test:{}/", address.port());
                let sent = BlockingClient::try_new(config)
                    .unwrap()
                    .send(Request::get(&url).unwrap());
                assert_eq!(sent.unwrap().status, 204, "{}", way.name);
                &way.request
            };
            assert_eq!(*known.0.lock().unwrap(), way.looked_up, "{}", way.name);
            assert_eq!(lines.lock().unwrap().pop().as_ref(), Some(first_line));
            let timers = timers.0.lock().unwrap();
            assert!(
                timers.iter().any(|ahead| *ahead > DELAY / 2),
                "{}: {timers:?}",
                way.name
            );
        }
    }
    task.finish().unwrap();
}

/// This is a build of straumr-http with both of its drivers, whichever a client uses. Lookups and the roots have threads of their own all the same. Here the only
/// thread of Tokio's pool waits for the lookup of a task: queued for that pool, it would never begin.
#[test]
fn lookups_and_roots_wait_for_no_pool_of_the_runtime() {
    // The system has to answer for a name that does not exist, which can take it a while.
    let limit = straumr_test_support::patience() * 6;
    straumr_test_support::watched(limit, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let context = DialContext::new(DialOptions {
            dns: DnsPool::new(NonZeroUsize::MIN),
            ..DialOptions::default()
        });
        let policy = TlsPolicy::default();
        let (threads, names) = mpsc::channel();
        let (begun, has_begun) = mpsc::channel();
        let ask = |begun: Option<mpsc::Sender<()>>| {
            let (context, policy, threads) = (context.clone(), policy.clone(), threads.clone());
            async move {
                let observer = DialWaitObserver::new(move |wait| {
                    if wait == DialWait::Resolver {
                        let name = thread::current().name().map(str::to_owned);
                        threads.send(name).unwrap();
                        if let Some(begun) = &begun {
                            begun.send(()).unwrap();
                        }
                    }
                });
                drop(context.resolve("a.invalid", 1, &observer).await);
                // Whether this host has any is not the question.
                drop(policy.preload().await);
            }
        };
        let blocking = ask(None);
        let (taken, is_taken) = mpsc::channel();
        let work = runtime.spawn_blocking(move || {
            taken.send(()).unwrap();
            has_begun.recv().unwrap();
            tokio::runtime::Handle::current().block_on(blocking);
        });
        is_taken.recv().unwrap();
        runtime.block_on(ask(Some(begun)));
        runtime.block_on(work).unwrap();
        for _ in 0..2 {
            let name = names.try_recv().unwrap();
            assert_eq!(
                name.as_deref(),
                Some(
                    straumr_diagnostics::ThreadRole::Offload
                        .thread_name()
                        .as_ref()
                )
            );
        }
    });
}

/// The one place of the pool is taken, so no lookup can begin.
#[test]
fn every_connector_waits_for_the_clients_pool() {
    let pool = DnsPool::new(NonZeroUsize::MIN);
    let (taken, is_taken) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(Some(released));
    let own = DialContext::new(DialOptions {
        dns: pool.clone(),
        ..DialOptions::default()
    });
    let holder = thread::spawn(move || {
        let observer = DialWaitObserver::new(move |wait| {
            // Said by the thread that is about to ask the system, which has the place.
            if wait == DialWait::Resolver {
                taken.send(()).unwrap();
                let released = released.lock().unwrap().take().unwrap();
                assert_eq!(
                    released.recv_timeout(patience()),
                    Err(mpsc::RecvTimeoutError::Disconnected)
                );
            }
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        drop(runtime.block_on(own.resolve("a.invalid", 1, &observer)));
    });
    is_taken.recv_timeout(patience()).unwrap();
    let short = Duration::from_millis(300);
    for way in ways(([127, 0, 0, 1], 9).into()) {
        let dialer = ws::Dialer::new()
            .with_connector(Arc::clone(&way.connector))
            .with_dns_pool(pool.clone())
            .with_timeout(straumr_time::Timeout::After(short));
        let request = ws::ClientHandshake::template();
        let error = ws::blocking::dial("ws://a.invalid/", &request, &dialer).unwrap_err();
        let stage = ws::Stage::Transport(straumr_http::ConnectorStage::Resolve);
        assert!(
            error.reason.timeout_stage() == Some(stage),
            "{}: {error:?}",
            way.name
        );
        let mut config = Config {
            connector: way.connector,
            connect_timeout: straumr_time::Timeout::After(
                straumr_http::NonZeroDuration::new(short).unwrap(),
            ),
            total_timeout: straumr_time::Timeout::After(patience()),
            ..Config::default()
        };
        config.dial.dns = pool.clone();
        let sent = BlockingClient::try_new(config)
            .unwrap()
            .send(Request::get("http://a.invalid/").unwrap());
        let error = sent.err().unwrap();
        assert_eq!(error.kind(), ErrorKind::ConnectTimeout, "{}", way.name);
        assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
        assert!(
            matches!(
                error.connector(),
                Some(straumr_http::ConnectReason::Timeout {
                    waiting: Some(DialWait::Local),
                    ..
                })
            ),
            "{} {error:?}",
            way.name
        );
    }
    drop(release);
    straumr_test_support::joined("holder", patience(), holder);
}
