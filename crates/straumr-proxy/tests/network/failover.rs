use super::*;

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
                let left = left.spend(Duration::from_millis(millis));
                ask.clone()
                    .trying(straumr_dial::socket::Coverage::All, async move {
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
                Does::Silent => ask
                    .clone()
                    .trying(straumr_dial::socket::Coverage::All, async move {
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
                    queue.lock().unwrap().push(ask);
                    Dialling::local(std::future::pending())
                }
                Does::HangLater(millis) => {
                    let hand = Arc::clone(&hand);
                    let waits = later(ask, millis, mute());
                    Dialling::local(async move {
                        drop(waits.await);
                        hand.slip(Duration::from_millis(1100));
                        Err(DialError::Expired(straumr_dial::socket::DialWait::Local))
                    })
                }
                Does::OpenSlipping(millis) => {
                    let hand = Arc::clone(&hand);
                    let opens = later(ask, millis, Peer::new(OPEN));
                    Dialling::local(async move {
                        let stream = opens.await;
                        hand.slip(Duration::from_millis(20));
                        stream
                    })
                }
                Does::Hang => {
                    let hand = Arc::clone(&hand);
                    ask.clone()
                        .trying(straumr_dial::socket::Coverage::All, async move {
                            hand.slip(Duration::from_secs(60));
                            Err(DialError::Expired(straumr_dial::socket::DialWait::Local))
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
                .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(10)))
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
            let first = two
                .connector
                .clone()
                .with_down_ttl(straumr_base::time::Timeout::After(Duration::ZERO));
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
    use straumr_dial::{Connector, Driver, HttpProtocol, OriginHost};
    use straumr_http::Cutoff;
    let tunnels = |url: &str| {
        let proxy = Proxy::parse(url).unwrap();
        Route::Proxy(proxy.with_header("X-Only", "connect").unwrap())
    };
    let forwards = |url: &str| Route::Proxy(Proxy::parse(url).unwrap());
    use straumr_proxy::{Exchange, LoginError, LoginIdentity, LoginProvider, LoginScheme};
    #[derive(Default)]
    struct Changing(Mutex<Vec<String>>);
    impl LoginProvider for Changing {
        fn select(&self, proxy: &Proxy) -> Option<LoginIdentity> {
            let mut calls = self.0.lock().unwrap();
            let first = !calls.contains(&proxy.host());
            calls.push(proxy.host());
            first.then_some(LoginIdentity::INDEPENDENT)
        }
        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            panic!("no challenge")
        }
    }
    for (second, login, then) in [
        (tunnels(HTTP[1]), false, "b.test:80"),
        (forwards(HTTP[1]), false, "a.test:80"),
        (forwards(HTTP[1]), true, "b.test:80"),
    ] {
        let two = Two::new(&HTTP, Does::Mute, Does::Open);
        let network = Arc::<Fake>::clone(&two.fake) as Arc<dyn Network>;
        let first = if login {
            forwards(HTTP[0])
        } else {
            tunnels(HTTP[0])
        };
        let routes = Resolver::routes(vec![first, second]);
        let provider = Arc::new(Changing::default());
        let mut connector = ProxyConnector::new_with_clock(routes, two.clock.handle());
        if login {
            connector = connector.with_login(Arc::<Changing>::clone(&provider));
        }
        let connector = HttpConnector::new(connector.with_network(network)).forward_http();
        let connect = || {
            connector.connect(straumr_dial::Target {
                origin: OriginHost::from_url("http://o.test/".parse().unwrap()).unwrap(),
                address: None,
                preferred_protocol: HttpProtocol::Http1,
                context: straumr_dial::DialContext::new(Default::default()),
                driver: Driver::Blocking,
                deadline: Cutoff::after(two.clock.handle(), Duration::from_secs(8)),
                requirement: straumr_dial::RouteRequirement::Any,
            })
        };
        let mut first = connect();
        assert!(block_on(poll_once(&mut first)).is_none());
        two.clock.advance(Duration::from_secs(4));
        assert!(block_on(poll_once(&mut first)).unwrap().is_ok());
        assert_eq!(two.fake.dialled(), ["a.test:80", "b.test:80"]);
        if login {
            let calls = std::mem::take(&mut *provider.0.lock().unwrap());
            assert_eq!(calls, ["a.test", "b.test"]);
        }
        two.now(Does::Open, Does::Open);
        assert!(block_on(poll_once(connect())).unwrap().is_ok());
        assert_eq!(two.fake.dialled(), [then]);
        if login {
            let mut calls = provider.0.lock().unwrap().clone();
            calls.sort();
            assert_eq!(calls, ["a.test", "b.test"]);
        }
    }
}

/// Two attempts begin at almost the same time, and one waits for the other's turn with
/// the password. Then they were silent one after the other.
#[test]
fn a_turn_with_a_login_comes_before_the_wait_for_the_proxy() {
    use Does::*;
    for ms in [499, 500] {
        let mut two = Two::new(&["http://u:p@a.test", HTTP[1]], Silent, Open);
        two.connector = two
            .connector
            .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(2)));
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
        two.connector = short
            .clone()
            .with_timeout(straumr_base::time::Timeout::After(Duration::from_millis(
                2500,
            )));
        assert_eq!(two.asked("o", &[]), "a");
        two.connector = short;
        assert_eq!(two.asked("o", &[]), "a");
    }
}

#[test]
fn a_turn_spent_entirely_waiting_for_a_login_keeps_the_remaining_time() {
    use Does::*;
    let mut two = Two::new(&["http://u:p@a.test", HTTP[1]], Silent, Open);
    two.connector = two
        .connector
        .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(2)));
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
    two.connector = (two.connector).with_timeout(straumr_base::time::Timeout::After(
        Duration::from_millis(millis),
    ));
    two
}
fn is_proxy(route: &RouteTaken, url: &str) -> bool {
    *route == RouteTaken::Proxy(Proxy::parse(url).unwrap().address().clone())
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
            limit: straumr_proxy::TimeLimit::ConnectorShare,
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
        assert!(matches!(
            refused.error,
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRequired
            )
        ));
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
        assert!(matches!(
            error.route_error().unwrap(),
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRequired
            )
        ));
        let [other] = error.others() else {
            panic!("{error:?}");
        };
        assert!(is_proxy(&other.route, HTTP[0]));
        assert!(matches!(
            other.error,
            Error::Timeout {
                limit: straumr_proxy::TimeLimit::ConnectorShare,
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
        assert!(
            matches!(
                error.route_error().unwrap(),
                straumr_proxy::RouteError::Handshake(
                    straumr_proxy::HandshakeError::AuthenticationRequired
                )
            ) && asked == "b a"
        );
        assert!(matches!(
            error.others()[0].error,
            Error::Timeout {
                limit: straumr_proxy::TimeLimit::ConnectorShare,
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
            let dial = two.queued.lock().unwrap()[0]
                .trying(straumr_dial::socket::Coverage::All, std::future::pending());
            assert!(block_on(poll_once(dial)).is_none());
        }
        two.clock.advance(Duration::from_millis(100));
        let error = block_on(poll_once(&mut connect)).unwrap().unwrap_err();
        assert!(matches!(
            error.route_error().unwrap(),
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRequired
            )
        ));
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
    assert!(matches!(
        error.route_error().unwrap(),
        straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::AuthenticationRequired)
    ));
    // The other one had not failed.
    assert!(is_proxy(error.route().unwrap(), HTTP[0]) && error.others().is_empty());

    // It answers in its turn, and then it has all of the time and nobody else begins.
    let two = limited(&HTTP, StallLater(900), Open, 2000);
    let (done, asked) = two.connect("o", &[900, 100, 1000]);
    assert!(matches!(
        why(done),
        Error::Timeout {
            limit: straumr_proxy::TimeLimit::Connector,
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
    assert!(matches!(error.route_error().unwrap(), Error::Dial { .. }));
    let [first] = error.others() else {
        panic!("{error:?}");
    };
    assert!(is_proxy(&first.route, HTTP[0]));
    // All of the time was over, and not its part alone.
    assert!(matches!(
        first.error,
        Error::Timeout {
            limit: straumr_proxy::TimeLimit::Connector,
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
        straumr_proxy::ConnectFailure::BeforeNextRoute(straumr_proxy::TimeLimit::Connector)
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
    two.connector = ten
        .clone()
        .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(2)));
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
        *route == RouteTaken::Proxy(Proxy::parse(url).unwrap().address().clone())
    };
    assert!(is(tunnel.route(), HTTP[0]));
    let [refused] = tunnel.earlier() else {
        panic!("{:?}", tunnel.earlier());
    };
    assert!(is(&refused.route, HTTP[1]));
    assert!(matches!(
        refused.error,
        straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Refused { .. })
    ));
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
        assert!(
            matches!(
                error.route_error().unwrap(),
                straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Refused { .. })
            ),
            "{error:?}"
        );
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
        assert!(
            matches!(
                error.route_error().unwrap(),
                straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Refused { .. })
            ),
            "{error:?}"
        );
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
        ask.clone()
            .trying(straumr_dial::socket::Coverage::Partial, async move {
                std::future::poll_fn(|_| match ask.cutoff().expired() {
                    true => Poll::Ready(()),
                    false => Poll::Pending,
                })
                .await;
                assert!(matches!(
                    ask.trying(straumr_dial::socket::Coverage::All, std::future::pending())
                        .await,
                    Err(DialError::Expired(straumr_dial::socket::DialWait::Local))
                ));
                count.fetch_add(1, SeqCst);
                Err(DialError::Expired(straumr_dial::socket::DialWait::Local))
            })
    });
    let routes = HTTP.map(|p| Route::Proxy(Proxy::parse(p).unwrap()));
    let c = ProxyConnector::new_with_clock(Resolver::routes(routes.to_vec()), clock.handle())
        .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(10)))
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
