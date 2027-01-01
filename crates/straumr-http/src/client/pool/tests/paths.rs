use super::*;
use straumr_dial::RouteChanges;

/// What a client does with the route of a path, on connections without a peer.
struct Ways {
    pool: Arc<Pool>,
    key: Arc<url::Origin>,
    home: Home,
    cfg: Config,
    clock: Arc<straumr_test_support::HandClock>,
    end: Cutoff,
    changes: RouteChanges,
}
impl Ways {
    fn new(cfg: Config) -> Self {
        let clock = straumr_test_support::HandClock::new();
        Self {
            pool: Pool::new(&cfg, ClientPurpose::Application),
            key: key("a.test"),
            home: home(),
            end: Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off),
            clock,
            cfg,
            changes: RouteChanges::new(),
        }
    }
    fn clear_connections(&self) {
        let gone = std::mem::take(&mut self.pool.lock().get_mut(&self.key).unwrap().connections);
        drop(gone);
    }
    fn question(&self, path: &str) -> Question<'_> {
        Question {
            path: path.into(),
            changes: self.changes.watch(),
        }
    }
    fn recall(&self, path: &str, after: Option<Stamp>) -> Recalled {
        let (key, home, end) = (&self.key, &self.home, &self.end);
        let recalled = self.pool.recall(
            key,
            HttpProtocol::Http1,
            self.question(path),
            home,
            after,
            end,
        );
        recalled.unwrap()
    }
    fn ask(&self, path: &str) -> Asked {
        let Recalled::Ask(asked) = self.recall(path, None) else {
            panic!("it is known")
        };
        asked
    }
    fn is_known(&self, path: &str) -> bool {
        matches!(self.recall(path, None), Recalled::Reused(_))
    }
    fn learn(&self, asked: Asked, way: &RouteId) {
        let mut origins = self.pool.lock();
        let used = self.pool.number(&mut origins);
        let origin = origins.get_mut(&self.key).unwrap();
        self.pool.learn(origin, asked, way, used, self.clock.time());
    }
    /// A connection that goes this way, and is idle from then on.
    async fn open(&self, way: &RouteId) {
        let route = Chosen(way.clone());
        let checkout = self.pool.test_checkout(
            &self.key,
            HttpProtocol::Http1,
            route,
            &self.home,
            None,
            &self.end,
        );
        let Checkout::Dial(ticket) = checkout.await.unwrap() else {
            panic!()
        };
        let io = futures_lite::io::Cursor::new(Vec::new());
        let transport = Transport::origin(io, HttpProtocol::Http1);
        let settings = settings(&self.cfg);
        drop(ticket.connected(transport, &settings, self.end.clock()));
    }
    /// Also if nobody has the way any more.
    fn has(&self, path: &str) -> bool {
        let key = (self.home.id(), path.into());
        self.pool.lock()[&self.key].paths.contains_key(&key)
    }
    fn known_way(&self, path: &str) -> Option<RouteId> {
        let origins = self.pool.lock();
        let known = origins
            .get(&self.key)?
            .paths
            .get(&(self.home.id(), path.into()));
        known?.route.upgrade()
    }
}

#[tokio::test]
async fn a_departed_http1_fallback_allows_a_shared_dial() {
    let ways = Ways::new(Config {
        max_connections_per_host: crate::ConnectionsPerHost::new(1).unwrap(),
        ..Config::default()
    });
    let way = RouteId::new();
    let asked = ways.ask("/a");
    ways.open(&way).await;
    ways.learn(asked, &way);
    // The empty cursor gives the idle pump EOF.
    straumr_test_wait::eventually_async("idle HTTP/1 EOF", async || {
        ways.pool.lock()[&ways.key].connections[0].entry.leaving()
    })
    .await;
    assert!(matches!(
        ways.pool
            .recall(
                &ways.key,
                HttpProtocol::Http2,
                ways.question("/a"),
                &ways.home,
                None,
                &ways.end
            )
            .unwrap(),
        Recalled::Ask(_)
    ));
    let checkout = || {
        ways.pool.test_checkout(
            &ways.key,
            HttpProtocol::Http2,
            Chosen(way.clone()),
            &ways.home,
            None,
            &ways.end,
        )
    };
    let Checkout::Dial(ticket) = checkout().await.unwrap() else {
        panic!()
    };
    let mut waiter = std::pin::pin!(checkout());
    assert!(poll_once(&mut waiter).await.is_none());
    ticket.failed(Error::from(crate::ConnectError::new(
        crate::ConnectReason::Other,
    )));
    assert_eq!(waiter.await.err().unwrap().kind(), ErrorKind::Connect);
}

/// The paths that go the same way have their connections in common.
#[tokio::test]
async fn a_path_goes_the_way_that_was_found_for_it() {
    let ways = Ways::new(Config::default());
    let [one, two] = two_ways();
    let asked = ways.ask("/a");
    ways.open(&one).await;
    ways.learn(asked, &one);
    assert!(ways.is_known("/a"));
    ways.learn(ways.ask("/b"), &one);
    assert!(ways.is_known("/b") && ways.is_known("/a"));
    // One that is found to go elsewhere uses none of those.
    ways.learn(ways.ask("/c"), &two);
    assert!(!ways.is_known("/c"));
    // Nor does whoever comes back from a connection that was lost after all of them.
    let after = ways.pool.lost();
    assert!(matches!(ways.recall("/a", Some(after)), Recalled::Ask(_)));
    // The way is known for as long as anybody has it.
    let Recalled::Reused(held) = ways.recall("/a", None) else {
        panic!()
    };
    drop(one);
    assert!(ways.known_way("/a").is_some());
    assert!(
        matches!(ways.recall("/a", None), Recalled::Ask(_)),
        "in use"
    );
    drop(held);
    ways.clear_connections();
    // Its pump has it too, and the pool until the next connection.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    ways.open(&two).await;
    assert!(ways.known_way("/a").is_none());
}

/// A script can say something else for the same path at any time. Lookups run side by side and
/// end in any order.
#[tokio::test]
async fn the_answer_to_the_last_question_counts() {
    let ways = Ways::new(Config::default());
    let [one, two] = two_ways();
    let (first, second) = (ways.ask("/a"), ways.ask("/a"));
    ways.open(&one).await;
    ways.learn(second, &two);
    ways.learn(first, &one);
    assert!(ways.known_way("/a") == Some(two));
    ways.learn(ways.ask("/a"), &one);
    assert!(ways.known_way("/a") == Some(one));
}

/// Though the request that asked gets no connection, the paths go the new way, and no earlier
/// answer comes after it.
#[tokio::test]
async fn an_answer_counts_without_a_connection_for_it() {
    let checkout = async |ways: &Ways, asked, way: &RouteId| {
        let way = Way::Answer(asked, way.clone());
        let end = &ways.end;
        let network = Network::default();
        let pool = &ways.pool;
        let checkout = pool.checkout(HttpProtocol::Http1, way, network, None, end);
        checkout.await.err().map(|e| e.kind())
    };
    let [one, two] = two_ways();
    let ways = Ways::new(Config {
        max_connections_per_host: crate::ConnectionsPerHost::new(1).unwrap(),
        ..Config::default()
    });
    let first = ways.ask("/a");
    ways.open(&one).await;
    ways.learn(first, &one);
    let Recalled::Reused(busy) = ways.recall("/a", None) else {
        panic!()
    };
    let (old, new) = (ways.ask("/a"), ways.ask("/a"));
    let full = Some(ErrorKind::PoolFull(PoolLimit::ConnectionsPerHost));
    assert_eq!(checkout(&ways, new, &two).await, full);
    drop(busy);
    assert!(!ways.is_known("/a"));
    ways.learn(old, &one);
    assert!(ways.known_way("/a") == Some(two.clone()));
    // Nor has the request any time for one.
    let last = ways.ask("/a");
    let way = Way::Answer(last, one.clone());
    let late = ways.end.within(Duration::ZERO);
    let late = ways
        .pool
        .checkout(HttpProtocol::Http1, way, Network::default(), None, &late);
    assert_eq!(late.await.err().unwrap().kind(), ErrorKind::ConnectTimeout);
    assert!(ways.known_way("/a") == Some(one.clone()));

    // There is not even room for the origin.
    let mut cfg = Config::default();
    cfg.limits.origins = crate::OriginCount::new(1).unwrap();
    let ways = Ways::new(cfg);
    let other = key("b.test");
    let dial = ways.pool.test_checkout(
        &other,
        HttpProtocol::Http1,
        Shared,
        &ways.home,
        None,
        &ways.end,
    );
    let dial = dial.await.unwrap();
    let (old, new) = (ways.ask("/a"), ways.ask("/a"));
    let full = Some(ErrorKind::PoolFull(PoolLimit::Origins));
    assert_eq!(checkout(&ways, new, &two).await, full);
    drop(dial);
    ways.open(&one).await;
    ways.learn(old, &one);
    assert!(ways.known_way("/a").is_none());
}

/// Otherwise an old answer would pass for the only one, once the newer is forgotten.
#[tokio::test]
async fn an_answer_that_is_older_than_what_was_forgotten_is_not_kept() {
    for whole_origin in [false, true] {
        let mut cfg = Config::default();
        cfg.limits.origins = crate::OriginCount::new(1).unwrap();
        let ways = Ways::new(cfg);
        let [one, two] = two_ways();
        let old = ways.ask("/a");
        ways.open(&one).await;
        ways.learn(ways.ask("/a"), &two);
        if whole_origin {
            let other = key("b.test");
            let dial = ways.pool.test_checkout(
                &other,
                HttpProtocol::Http1,
                Shared,
                &ways.home,
                None,
                &ways.end,
            );
            drop(dial.await.unwrap());
            ways.open(&one).await;
        } else {
            for i in 1..KNOWN_PATHS {
                ways.learn(ways.ask(&format!("/{i}")), &two);
            }
            assert!(ways.known_way("/a").is_some());
            ways.learn(ways.ask("/last"), &two);
        }
        assert!(ways.known_way("/a").is_none());
        ways.learn(old, &one);
        assert!(ways.known_way("/a").is_none());
        ways.learn(ways.ask("/a"), &one);
        assert!(ways.known_way("/a") == Some(one));
    }
}

/// What was used last stays longest, among all that there is room for and in time.
#[tokio::test]
async fn a_route_is_remembered_from_its_last_use() {
    let ways = Ways::new(Config::default());
    let timeout = ways
        .cfg
        .idle_pool
        .unwrap()
        .timeout
        .get()
        .expect("finite test budget");
    let [way, other] = two_ways();
    let asked = ways.ask("/a");
    ways.open(&way).await;
    ways.learn(asked, &way);
    for i in 0..KNOWN_PATHS * 2 {
        assert!(ways.is_known("/a"), "{i}");
        ways.learn(ways.ask(&format!("/{i}")), &other);
    }
    assert_eq!(ways.pool.lock()[&ways.key].paths.len(), KNOWN_PATHS);
    for _ in 0..3 {
        ways.clock.advance(timeout * 2 / 3);
        assert!(ways.is_known("/a"));
    }
    ways.clock.advance(timeout);
    // The pump has not run, so the connection is still there.
    assert!(!ways.is_known("/a"));
    ways.learn(ways.ask("/a"), &way);
    assert!(ways.is_known("/a"));
}

/// The connection stays for whoever is found to go its way.
#[tokio::test]
async fn a_change_has_every_path_asked_for_again() {
    let mut ways = Ways::new(Config::default());
    let [one, two] = two_ways();
    let asked = ways.ask("/a");
    ways.open(&one).await;
    ways.learn(asked, &one);
    ways.learn(ways.ask("/b"), &one);
    ways.changes.advance();
    assert!(!ways.is_known("/a") && !ways.is_known("/b"));
    ways.learn(ways.ask("/a"), &one);
    assert!(ways.is_known("/a"), "on the same connection");
    ways.learn(ways.ask("/b"), &two);
    assert!(!ways.is_known("/b"));
    assert_eq!(ways.pool.lock()[&ways.key].connections.len(), 1);
    // Nor is the answer of one connector good for another, however often that has changed.
    ways.changes = RouteChanges::new();
    ways.changes.advance();
    assert!(!ways.is_known("/a"));
}

/// It is not kept, and does nothing to what is known since.
#[tokio::test]
async fn an_answer_that_a_change_has_overtaken_is_not_kept() {
    let ways = Ways::new(Config::default());
    let [old, new] = two_ways();
    let [first, second, gone, late] = ["/a", "/b", "/c", "/late"].map(|path| ways.ask(path));
    ways.open(&new).await;
    ways.changes.advance();
    let unseen = ways.ask("/unseen");
    ways.learn(first, &old);
    assert!(!ways.has("/a"));
    ways.learn(ways.ask("/b"), &new);
    for i in 1..KNOWN_PATHS {
        ways.learn(ways.ask(&format!("/{i}")), &new);
    }
    ways.learn(second, &old);
    // As of a request that has no more time, and as of one whose origin is gone.
    let now = ways.clock.time();
    ways.pool
        .hear(&ways.key, &Chosen(old.clone()), Some(late), now);
    ways.pool
        .hear(&key("gone.test"), &Chosen(old), Some(gone), now);
    assert!(!ways.has("/late"));
    assert!(ways.is_known("/b") && ways.is_known("/1"));
    assert_eq!(ways.pool.lock()[&ways.key].paths.len(), KNOWN_PATHS);
    ways.learn(unseen, &new);
    assert!(ways.is_known("/unseen"));
}

/// Also where answers by other changes came in between and are void since.
#[tokio::test]
async fn an_entry_that_is_forgotten_stands_for_all_that_it_replaced() {
    let mut ways = Ways::new(Config::default());
    let [one, two] = two_ways();
    let (first, second) = (ways.ask("/a"), ways.ask("/a"));
    ways.open(&one).await;
    ways.learn(second, &two);
    let changes = std::mem::take(&mut ways.changes);
    ways.learn(ways.ask("/a"), &two);
    for i in 1..KNOWN_PATHS {
        ways.learn(ways.ask(&format!("/{i}")), &two);
    }
    assert!(ways.has("/a"));
    ways.changes.advance();
    ways.changes = changes;
    ways.learn(ways.ask("/last"), &two);
    assert!(!ways.has("/a"));
    ways.learn(first, &one);
    assert!(!ways.has("/a"));
}

/// A different source cannot date a remembered route, even for the same home.
#[tokio::test]
async fn a_route_from_a_clock_that_is_gone_is_asked_for_again() {
    let mut ways = Ways::new(Config::default());
    let way = RouteId::new();
    let asked = ways.ask("/a");
    ways.open(&way).await;
    ways.learn(asked, &way);
    assert!(ways.is_known("/a"));
    ways.clear_connections();
    ways.clock = straumr_test_support::HandClock::new();
    ways.end = Cutoff::after(ways.clock.handle(), straumr_base::time::Timeout::Off);
    let asked = ways.ask("/a");
    ways.open(&way).await;
    ways.learn(asked, &way);
    assert!(ways.is_known("/a"));
}

#[tokio::test]
async fn no_route_is_remembered_that_is_of_no_use() {
    let long = "/".repeat(KNOWN_PATH_BYTES + 1);
    let single = Config {
        idle_pool: None,
        ..Config::default()
    };
    for (cfg, path) in [(Config::default(), &*long), (single, "/a")] {
        let ways = Ways::new(cfg);
        let way = RouteId::new();
        let asked = ways.ask(path);
        ways.open(&way).await;
        ways.learn(asked, &way);
        assert!(ways.known_way(path).is_none());
    }
}

#[tokio::test]
async fn eviction_in_another_origin_can_require_a_fresh_lookup() {
    let ways = Ways::new(Config::default());
    let other = Ways {
        key: key("b.test"),
        pool: std::sync::Arc::clone(&ways.pool),
        ..Ways::new(Config::default())
    };
    let [one, two] = two_ways();
    ways.open(&one).await;
    other.open(&two).await;
    let old = ways.ask("/unseen");
    for i in 0..=KNOWN_PATHS {
        other.learn(other.ask(&format!("/{i}")), &two);
    }
    ways.learn(old, &one);
    assert!(ways.known_way("/unseen").is_none());
    ways.learn(ways.ask("/unseen"), &one);
    assert!(ways.known_way("/unseen") == Some(one));
}

#[cfg(feature = "blocking")]
#[tokio::test]
async fn settings_path_budget_counts_both_homes() {
    let mut ways = Ways::new(Config::default());
    let [one, two] = two_ways();
    ways.open(&one).await;
    ways.learn(ways.ask("/same"), &one);
    for i in 1..KNOWN_PATHS {
        ways.learn(ways.ask(&format!("/{i}")), &one);
    }
    assert!(ways.known_way("/same").as_ref() == Some(&one));
    ways.home = Home::Thread;
    ways.learn(ways.ask("/same"), &two);
    assert!(ways.known_way("/same").as_ref() == Some(&two));
    ways.home = home();
    assert!(ways.known_way("/same").is_none());
    assert_eq!(ways.pool.lock()[&ways.key].paths.len(), KNOWN_PATHS);
}

/// A route can own code that comes back to the pool, even when an old
/// connection and its waiting list are all that remember it.
#[tokio::test]
async fn retired_routes_release_their_owners_after_unlocking() {
    struct Owner {
        pool: Weak<Pool>,
        released: Arc<std::sync::OnceLock<bool>>,
        _payload: straumr_test_wait::hostile::Payload,
    }
    impl Drop for Owner {
        fn drop(&mut self) {
            let pool = self.pool.upgrade().unwrap();
            self.released
                .set(pool.origins.try_lock().is_some())
                .unwrap();
        }
    }

    for evict_origin in [false, true] {
        let mut cfg = Config::default();
        cfg.limits.origins = crate::OriginCount::new(1).unwrap();
        cfg.max_connections_per_host = crate::ConnectionsPerHost::new(1).unwrap();
        let ways = Ways::new(cfg);
        let released = Arc::default();
        let (payload, drops) = straumr_test_wait::hostile::Payload::counted();
        let id = RouteId::holding(Owner {
            pool: Arc::downgrade(&ways.pool),
            released: Arc::clone(&released),
            _payload: payload,
        });
        let asked = ways.ask("/old");
        ways.open(&id).await;
        ways.learn(asked, &id);
        drop(id);
        assert!(ways.is_known("/old"));
        if evict_origin {
            drop(
                ways.pool
                    .test_checkout(
                        &key("other.test"),
                        HttpProtocol::Http1,
                        Shared,
                        &ways.home,
                        None,
                        &ways.end,
                    )
                    .await
                    .unwrap(),
            );
        } else {
            straumr_test_wait::eventually_async("idle EOF", async || {
                ways.pool.lock()[&ways.key].connections[0].entry.leaving()
            })
            .await;
            ways.open(&RouteId::new()).await;
        }
        assert_eq!(released.get(), Some(&true));
        assert_eq!(drops.count(), 1);
    }
}
