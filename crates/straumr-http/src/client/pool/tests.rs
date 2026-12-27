use super::*;
use RoutePartition::{Path, Shared};
use futures_lite::future::poll_once;
use straumr_test_support::paused;

fn key(host: &str) -> Arc<url::Origin> {
    Arc::new(Url::parse(&format!("https://{host}/")).unwrap().origin())
}

fn settings(cfg: &Config) -> Arc<Settings> {
    Arc::new(Settings::new(cfg.clone()).unwrap())
}
fn home() -> Home {
    Home::current(Driver::Tokio).unwrap()
}
/// With the slot too, which the dial would wait for.
async fn granted(checkout: impl Future<Output = Result<Checkout>>) -> Result<Checkout> {
    let checkout = checkout.await?;
    if let Checkout::Dial(ticket) = &checkout {
        ticket.slot().await;
    }
    Ok(checkout)
}
fn deadline() -> Cutoff {
    Cutoff::after(Driver::Tokio.clock(), Duration::from_secs(1))
}

#[tokio::test]
async fn checkout_observes_idle_expiry_before_the_pump_runs() {
    use tokio_util::compat::TokioAsyncReadCompatExt;

    let cfg = Config {
        max_connections_per_host: 1,
        ..Config::default()
    };
    let timeout = cfg.idle_pool.unwrap().timeout.get();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let clock = straumr_test_support::HandClock::new();
    let end = Cutoff::after(clock.handle(), Duration::MAX);
    let checkout = || pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end);
    let Checkout::Dial(ticket) = checkout().await.unwrap() else {
        panic!()
    };
    let (io, _peer) = tokio::io::duplex(4096);
    let transport = Transport::origin(io.compat(), Protocol::Http1);
    drop(
        ticket
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap(),
    );
    tokio::task::yield_now().await;
    assert!(clock.waits(timeout));
    clock.slip(timeout);
    assert!(matches!(checkout().await, Ok(Checkout::Dial(_))));
}

/// Its pump once woke every second to look at the time. Now it waits for the end of
/// its idle time alone, and time that passes before that costs nothing.
#[tokio::test]
async fn an_idle_connection_arms_no_new_timer() {
    use tokio_util::compat::TokioAsyncReadCompatExt;

    let cfg = Config::default();
    let timeout = cfg.idle_pool.unwrap().timeout.get();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let clock = straumr_test_support::HandClock::new();
    let end = Cutoff::after(clock.handle(), Duration::MAX);
    let checkout = || pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end);
    let Checkout::Dial(ticket) = checkout().await.unwrap() else {
        panic!()
    };
    let (io, _peer) = tokio::io::duplex(4096);
    let transport = Transport::origin(io.compat(), Protocol::Http1);
    let used = ticket.connected(transport, &settings(&cfg), end.clock());
    drop(used.unwrap());
    let settle = async || {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    };
    settle().await;
    assert!(clock.waits(timeout));
    let (made, step) = (clock.made(), Duration::from_millis(1100));
    for steps in 1..=3 {
        clock.advance(step);
        settle().await;
        assert_eq!(clock.made(), made, "after {steps} steps");
        assert!(clock.waits(timeout - step * steps));
    }
    assert!(matches!(checkout().await, Ok(Checkout::Reused(_))));
}

#[tokio::test(start_paused = true)]
async fn idle_limit_retires_excess_without_another_checkout() {
    use tokio::io::AsyncReadExt;
    use tokio_util::compat::TokioAsyncReadCompatExt;

    let cfg = Config {
        idle_pool: Some(IdlePool {
            timeout: NonZeroDuration::new(Duration::MAX).unwrap(),
            max_per_host: NonZeroUsize::new(1).unwrap(),
        }),
        ..Config::default()
    };
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let mut connections = Vec::new();
    for path in ["/a", "/b"] {
        let route = Path(path.into());
        let Checkout::Dial(ticket) = pool
            .checkout(&a, Protocol::Http1, route, &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let (io, peer) = tokio::io::duplex(4096);
        let transport = Transport::origin(io.compat(), Protocol::Http1);
        let held = ticket
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        connections.push((held, peer));
    }
    let (first, mut one) = connections.remove(0);
    let (second, mut two) = connections.remove(0);
    tokio::task::yield_now().await;
    drop(first);
    drop(second);
    tokio::task::yield_now().await;
    let mut buf = [0];
    assert!(poll_once(one.read(&mut buf)).await.is_none());
    assert_eq!(
        poll_once(two.read(&mut buf)).await.transpose().unwrap(),
        Some(0)
    );
}

#[tokio::test]
async fn pending_dial_counts_against_host_and_global_limits_until_cancelled() {
    let mut cfg = Config {
        max_connections_per_host: 1,
        ..Config::default()
    };
    cfg.limits.connections = 1;
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let (a, b) = (key("a.test"), key("b.test"));
    let home = home();
    let end = deadline();
    let dial = pool
        .checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
        .await
        .unwrap();
    for (k, limit) in [
        (&a, PoolLimit::ConnectionsPerHost),
        (&b, PoolLimit::Connections),
    ] {
        assert_eq!(
            pool.checkout(k, Protocol::Http1, Shared, &home, 0, &end)
                .await
                .err()
                .unwrap()
                .kind(),
            ErrorKind::PoolFull(limit)
        );
    }
    drop(dial);
    assert!(matches!(
        pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
            .await,
        Ok(Checkout::Dial(..))
    ));
}

#[tokio::test]
async fn origin_limit_evicts_only_the_oldest_eligible_origin() {
    let mut cfg = Config::default();
    cfg.limits.origins = 2;
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let (a, b, c) = (key("a.test"), key("b.test"), key("c.test"));
    let home = home();
    let end = deadline();
    let first = pool
        .checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
        .await
        .unwrap();
    let second = pool
        .checkout(&b, Protocol::Http1, Shared, &home, 0, &end)
        .await
        .unwrap();
    assert_eq!(
        pool.checkout(&c, Protocol::Http1, Shared, &home, 0, &end)
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::PoolFull(PoolLimit::Origins)
    );
    drop((first, second));
    drop(
        pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
            .await
            .unwrap(),
    );
    drop(
        pool.checkout(&c, Protocol::Http1, Shared, &home, 0, &end)
            .await
            .unwrap(),
    );
    let origins = pool.lock();
    assert!(origins.contains_key(&a) && origins.contains_key(&c));
    assert!(!origins.contains_key(&b));
}

/// The time stands still, so all of it happens at one instant.
#[tokio::test(start_paused = true)]
async fn h2_waiters_share_only_overlapping_failures_in_their_partition() {
    let cfg = Config::default();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let path = || Path("/a".into());
    let Checkout::Dial(ticket) = pool
        .checkout(&a, Protocol::Http2, path(), &home, 0, &end)
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut waiter = std::pin::pin!(pool.checkout(&a, Protocol::Http2, path(), &home, 0, &end));
    assert!(poll_once(&mut waiter).await.is_none());
    let expired = end.within(Duration::ZERO);
    assert_eq!(
        pool.checkout(&a, Protocol::Http2, path(), &home, 0, &expired)
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::ConnectTimeout
    );
    ticket.failed(Error::new(ErrorKind::Connect));
    assert_eq!(waiter.await.err().unwrap().kind(), ErrorKind::Connect);
    assert!(matches!(
        pool.checkout(&a, Protocol::Http2, Path("/b".into()), &home, 0, &end)
            .await,
        Ok(Checkout::Dial(..))
    ));
    assert!(matches!(
        pool.checkout(&a, Protocol::Http2, path(), &home, 0, &end)
            .await,
        Ok(Checkout::Dial(..))
    ));
}

#[tokio::test(start_paused = true)]
async fn h2_waiters_keep_the_failure_of_their_own_dial() {
    let pool = Pool::new(&Config::default(), ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout =
        |path: &str| pool.checkout(&a, Protocol::Http2, Path(path.into()), &home, 0, &end);
    let Checkout::Dial(first) = checkout("/a").await.unwrap() else {
        panic!()
    };
    let mut same = std::pin::pin!(checkout("/a"));
    assert!(poll_once(&mut same).await.is_none());
    // These routes cannot share a connection, so neither waits for
    // the other. Let both fail before the waiter runs.
    let Checkout::Dial(second) = checkout("/b").await.unwrap() else {
        panic!()
    };
    first.failed(Error::new(ErrorKind::Connect));
    second.failed(Error::new(ErrorKind::Proxy));
    // Even a fresh dial of the same route cannot hold up the answer.
    let again = checkout("/a").await.unwrap();
    assert!(matches!(again, Checkout::Dial(_)));
    assert_eq!(same.await.err().unwrap().kind(), ErrorKind::Connect);
}

#[tokio::test]
async fn an_http1_fallback_does_not_split_a_dial_on_another_route() {
    let cfg = Config::default();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout =
        |path: &str| pool.checkout(&a, Protocol::Http2, Path(path.into()), &home, 0, &end);
    let Checkout::Dial(first) = checkout("/a").await.unwrap() else {
        panic!()
    };
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
    let held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let Checkout::Dial(next) = checkout("/b").await.unwrap() else {
        panic!()
    };
    let mut waiter = std::pin::pin!(checkout("/b"));
    assert!(poll_once(&mut waiter).await.is_none());
    next.failed(Error::new(ErrorKind::Connect));
    assert_eq!(waiter.await.err().unwrap().kind(), ErrorKind::Connect);
    drop(held);
}

/// Each HTTP/1 connection serves one caller. Those who waited for a dial that
/// led to one, and whoever comes after them, do not wait for each other.
#[tokio::test]
async fn after_an_http1_fallback_everybody_dials_at_once() {
    let cfg = Config::default();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let mut waiters = [(); 2].map(|()| checkout());
    for waiter in &mut waiters {
        assert!(poll_once(waiter).await.is_none());
    }
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
    let held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let mut dials = Vec::new();
    for caller in waiters.into_iter().chain([checkout()]) {
        let dial = poll_once(caller).await;
        assert!(matches!(dial, Some(Ok(Checkout::Dial(_)))));
        dials.push(dial);
    }
    drop((dials, held));
}

/// The first of them is not polled, and the turn is not needed any more.
#[tokio::test(start_paused = true)]
async fn after_an_http1_fallback_nobody_waits_for_a_turn() {
    let cfg = Config::default();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let mut parked = checkout();
    assert!(poll_once(&mut parked).await.is_none());
    let waiter = tokio::spawn({
        let (pool, a, home, end) = (Arc::clone(&pool), Arc::clone(&a), home.clone(), end.clone());
        async move {
            pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
                .await
        }
    });
    tokio::task::yield_now().await;
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
    let begun = tokio::time::Instant::now();
    let _held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let dial = waiter.await.unwrap();
    assert!(matches!(dial, Ok(Checkout::Dial(_))));
    assert_eq!(begun.elapsed(), Duration::ZERO);
}

/// It is offered nothing then, and no pump arms a timer for an offer that nobody
/// needs. The pump can run on another thread, during the checkout.
#[tokio::test]
async fn who_finds_a_place_at_once_never_waits() {
    let cfg = Config::default();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout = || pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end);
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
    let _held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let route = RouteKey(Shared, home.id());
    let waiting = pool.lock().get_mut(&a).unwrap().waiting(&route);
    let before = waiting.joined();
    assert!(matches!(checkout().await, Ok(Checkout::Reused(_))));
    assert_eq!(waiting.joined(), before);
}

/// Somebody has to dial for want of a place. One that comes free then is
/// there for all others, whatever becomes of that dial. The one that is first
/// is not polled here, and costs the next no more than a moment.
#[tokio::test(start_paused = true)]
async fn a_place_that_comes_free_is_used_beside_a_dial() {
    let mut cfg = Config::default();
    cfg.limits.h2_streams = 1;
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let (io, _peer) = tokio::io::duplex(4096);
    let transport = Transport::origin(
        tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
        Protocol::Http2,
    );
    let held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let Checkout::Dial(second) = checkout().await.unwrap() else {
        panic!()
    };
    let mut waiter = checkout();
    assert!(poll_once(&mut waiter).await.is_none());
    drop(held);
    let mut next = checkout();
    assert!(poll_once(&mut next).await.is_none(), "it is offered");
    let asked = tokio::time::Instant::now();
    let next = next.await;
    assert!(matches!(next, Ok(Checkout::Reused(_))));
    assert!(asked.elapsed() < OFFER_TIME * 2);
    drop(next);
    second.failed(Error::new(ErrorKind::Connect));
    assert!(matches!(waiter.await, Ok(Checkout::Reused(_))));
}

/// Each caller goes again as soon as it is done, before anybody whom that
/// woke has run. The dial that they wait behind hangs, or is given up again and
/// again, and then the gate is open for a moment.
#[tokio::test(start_paused = true)]
async fn callers_that_come_back_take_turns_with_those_that_wait() {
    const CALLERS: usize = 8;
    const TURNS: usize = 20;
    for given_up in [false, true] {
        let mut cfg = Config {
            max_connections_per_host: 2,
            ..Config::default()
        };
        cfg.limits.h2_streams = 2;
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let a = key("a.test");
        let home = home();
        let end = Cutoff::after(Driver::Tokio.clock(), Duration::MAX);
        let Checkout::Dial(first) = pool
            .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let (io, _peer) = tokio::io::duplex(4096);
        let transport = Transport::origin(
            tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
            Protocol::Http2,
        );
        let held = first
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let Checkout::Reused(other) = pool
            .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let Checkout::Dial(stalled) = pool
            .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let done = Arc::new([const { AtomicUsize::new(0) }; CALLERS]);
        let mut callers = tokio::task::JoinSet::new();
        for i in 0..CALLERS {
            let (pool, a, end) = (Arc::clone(&pool), Arc::clone(&a), end.clone());
            let (home, done) = (home.clone(), Arc::clone(&done));
            callers.spawn(async move {
                loop {
                    let place = pool
                        .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
                        .await;
                    let place = match place.unwrap() {
                        Checkout::Reused(place) => place,
                        Checkout::Dialed(..) => panic!("nobody left one"),
                        Checkout::Dial(ticket) => {
                            assert!(given_up);
                            paused::pass(Duration::from_millis(3)).await;
                            drop(ticket);
                            paused::pass(Duration::from_millis(1)).await;
                            continue;
                        }
                    };
                    paused::pass(Duration::from_millis(1)).await;
                    done[i].fetch_add(1, SeqCst);
                    drop(place);
                }
            });
        }
        tokio::task::yield_now().await;
        let begun = tokio::time::Instant::now();
        let stalled = (!given_up).then_some(stalled);
        drop((held, other));
        while done.iter().any(|n| n.load(SeqCst) < TURNS) {
            if let Some(ended) = callers.try_join_next() {
                ended.unwrap();
                unreachable!("they go on for ever");
            }
            let turns = done.each_ref().map(|n| n.load(SeqCst));
            assert!(begun.elapsed() < Duration::from_secs(1), "{turns:?}");
            paused::pass(Duration::from_millis(1)).await;
        }
        let turns = done.each_ref().map(|n| n.load(SeqCst));
        let most = turns.iter().max().unwrap();
        // Who dials has no turn meanwhile.
        let more = if given_up { TURNS } else { 2 };
        assert!(*most <= TURNS + more, "{turns:?}");
        // While the dial still hangs, or they would get to make one.
        callers.abort_all();
        while let Some(ended) = callers.join_next().await {
            let error = ended.unwrap_err();
            assert!(error.is_cancelled(), "{error}");
        }
        drop(stalled);
    }
}

#[tokio::test(start_paused = true)]
async fn h2_waiters_wake_as_places_come_free_during_a_dial() {
    let mut cfg = Config::default();
    cfg.limits.h2_streams = 1;
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    // Both waiters join before the first connection even exists.
    let mut next = checkout();
    let mut other = checkout();
    assert!(poll_once(&mut next).await.is_none());
    assert!(poll_once(&mut other).await.is_none());
    let (io, _peer) = tokio::io::duplex(4096);
    let transport = Transport::origin(
        tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
        Protocol::Http2,
    );
    let held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let Checkout::Dial(stalled) = next.await.unwrap() else {
        panic!()
    };
    let mut waiter = checkout();
    assert!(poll_once(&mut waiter).await.is_none());
    assert!(poll_once(&mut other).await.is_none());
    // Release from a separate task so success requires a wake.
    tokio::spawn(async move { drop(held) });
    let Checkout::Reused(held) = waiter.await.unwrap() else {
        panic!()
    };
    assert!(poll_once(&mut other).await.is_none());
    tokio::spawn(async move { drop(held) });
    assert!(matches!(other.await, Ok(Checkout::Reused(_))));
    drop(stalled);
}

/// Who comes back from a lost connection shares the next one with others who do,
/// and is woken for a place there while a further dial hangs. Places on connections
/// from before are for the rest.
#[tokio::test(start_paused = true)]
async fn a_second_attempt_waits_only_for_connections_after_the_loss() {
    for protocol in [Protocol::Http1, Protocol::Http2] {
        let mut cfg = Config::default();
        cfg.limits.h2_streams = 1;
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout =
            |after| Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, after, &end));
        let mut peers = Vec::new();
        let mut connected = |dial, protocol| {
            let Checkout::Dial(ticket) = dial else {
                panic!()
            };
            let (io, peer) = tokio::io::duplex(4096);
            peers.push(peer);
            let io = tokio_util::compat::TokioAsyncReadCompatExt::compat(io);
            let transport = Transport::origin(io, protocol);
            ticket
                .connected(transport, &settings(&cfg), end.clock())
                .unwrap()
        };
        // It lies idle, and its protocol says nothing of what comes later.
        let old = connected(checkout(0).await.unwrap(), protocol);
        drop(old);
        let after = pool.lost();
        let mut first = checkout(after);
        let dial = poll_once(&mut first).await.expect("nothing to wait for");
        let mut second = checkout(after);
        assert!(poll_once(&mut second).await.is_none());
        let held = connected(dial.unwrap(), Protocol::Http2);
        // There is no place for it, so it dials, and that hangs.
        let stalled = second.await.unwrap();
        assert!(matches!(stalled, Checkout::Dial(_)));
        let mut third = checkout(after);
        assert!(poll_once(&mut third).await.is_none());
        let Checkout::Reused(before) = checkout(0).await.unwrap() else {
            panic!()
        };
        tokio::spawn(async move { drop(before) });
        paused::pass(OFFER_TIME / 2).await;
        assert!(poll_once(&mut third).await.is_none());
        tokio::spawn(async move { drop(held) });
        assert!(matches!(third.await, Ok(Checkout::Reused(_))));
    }
}

/// Another route holds the only idle permit, a connection of this one is in
/// use, and somebody dials a second.
#[tokio::test(start_paused = true)]
async fn a_connection_over_the_idle_limit_stays_for_callers_that_wait() {
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        Takes,
        GateOpens,
        DialFails,
        GivesUp,
        TimesOut,
    }
    use Then::*;
    for then in [Takes, GateOpens, DialFails, GivesUp, TimesOut] {
        let mut cfg = Config {
            idle_pool: Some(IdlePool {
                timeout: NonZeroDuration::new(Duration::MAX).unwrap(),
                max_per_host: NonZeroUsize::new(1).unwrap(),
            }),
            ..Config::default()
        };
        cfg.limits.h2_streams = 1;
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = |path: &str| {
            Box::pin(pool.checkout(&a, Protocol::Http2, Path(path.into()), &home, 0, &end))
        };
        let mut held = Vec::new();
        let mut peers = Vec::new();
        for path in ["/idle", "/b"] {
            let Checkout::Dial(ticket) = checkout(path).await.unwrap() else {
                panic!()
            };
            let (io, peer) = tokio::io::duplex(4096);
            let transport = Transport::origin(
                tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
                Protocol::Http2,
            );
            held.push(
                ticket
                    .connected(transport, &settings(&cfg), end.clock())
                    .unwrap(),
            );
            peers.push(peer);
        }
        let used = held.pop().unwrap();
        drop(held);
        let Checkout::Dial(stalled) = checkout("/b").await.unwrap() else {
            panic!()
        };
        let mut waiter = checkout("/b");
        assert!(poll_once(&mut waiter).await.is_none());
        let open = || {
            let origins = pool.lock();
            let connections = &origins.values().next().unwrap().connections;
            connections.iter().filter(|c| !c.entry.leaving()).count()
        };
        // Release from a separate task so success requires a wake.
        let release = async move { drop(used) };
        let mut stalled = Some(stalled);
        let taken = match then {
            Takes => {
                tokio::spawn(release);
                waiter.await
            }
            GateOpens => {
                release.await;
                drop(stalled.take());
                waiter.await
            }
            DialFails => {
                release.await;
                let error = Error::new(ErrorKind::Connect);
                stalled.take().unwrap().failed(error);
                waiter.await
            }
            GivesUp | TimesOut => {
                release.await;
                assert_eq!(open(), 2, "it stays while somebody waits");
                if then == TimesOut {
                    tokio::time::advance(Duration::from_secs(2)).await;
                }
                drop(waiter);
                assert_eq!(open(), 1, "nobody needs it any more");
                continue;
            }
        };
        assert!(matches!(taken, Ok(Checkout::Reused(_))));
        assert_eq!(open(), 2);
        drop(taken);
        assert_eq!(open(), 1);
    }
}

/// Callers can wait before there is a connection. The one that is dialed
/// then can be free again before any of them has looked.
#[tokio::test]
async fn a_new_connection_over_the_idle_limit_knows_who_waits() {
    let cfg = Config {
        idle_pool: Some(IdlePool {
            timeout: NonZeroDuration::new(Duration::MAX).unwrap(),
            max_per_host: NonZeroUsize::new(1).unwrap(),
        }),
        ..Config::default()
    };
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout = |path: &str| {
        Box::pin(pool.checkout(&a, Protocol::Http2, Path(path.into()), &home, 0, &end))
    };
    let connected = |dial| {
        let Checkout::Dial(ticket) = dial else {
            panic!()
        };
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
        ticket
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap()
    };
    drop(connected(checkout("/idle").await.unwrap()));
    let dial = checkout("/b").await.unwrap();
    let mut waiter = checkout("/b");
    assert!(poll_once(&mut waiter).await.is_none());
    drop(connected(dial));
    assert!(matches!(
        poll_once(waiter).await,
        Some(Ok(Checkout::Reused(_)))
    ));
}

#[tokio::test]
async fn h2_waiter_uses_checked_in_capacity() {
    let cfg = Config {
        max_connections_per_host: 1,
        ..Config::default()
    };
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let Checkout::Dial(ticket) = pool
        .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut waiter = std::pin::pin!(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
    assert!(poll_once(&mut waiter).await.is_none());
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
    let reservation = ticket
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    assert!(matches!(waiter.await, Ok(Checkout::Reused(_))));
    drop(reservation);
}

/// No other request can use its connection, so nobody waits for the dial of
/// another or is told of its failure. The limits hold all the same.
/// Nobody waits for a dial that was to bring HTTP/1. If a connector returns HTTP/2 all
/// the same, that connection is shared like any other.
#[tokio::test]
async fn an_unasked_h2_connection_is_shared_but_its_dial_is_not() {
    let cfg = Config::default();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout = || Box::pin(pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let second = poll_once(checkout()).await.expect("waits for a dial");
    assert!(matches!(second, Ok(Checkout::Dial(_))));
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
    let held = first.connected(transport, &settings(&cfg), end.clock());
    let _held = held.unwrap();
    assert!(matches!(checkout().await, Ok(Checkout::Reused(_))));
}

#[tokio::test]
async fn h2_requests_dial_at_once_when_reuse_is_disabled() {
    let cfg = Config {
        max_connections_per_host: 2,
        idle_pool: None,
        ..Config::default()
    };
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let second = poll_once(checkout()).await;
    assert!(matches!(second, Some(Ok(Checkout::Dial(_)))));
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
    let held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let third = poll_once(checkout()).await.expect("nothing to wait for");
    assert_eq!(
        third.err().unwrap().kind(),
        ErrorKind::PoolFull(PoolLimit::ConnectionsPerHost)
    );
    drop((second, held));
}

#[test]
fn a_parked_runtime_cannot_hold_up_another_runtimes_dial() {
    let pool = Pool::new(&Config::default(), ClientPurpose::Application);
    let a = key("a.test");
    let [one, two] = [(); 2].map(|()| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    });
    let (here, end) = one.block_on(async { (home(), deadline()) });
    let first = one
        .block_on(pool.checkout(&a, Protocol::Http2, Shared, &here, 0, &end))
        .unwrap();
    two.block_on(async {
        let there = home();
        let end = deadline();
        let other = poll_once(pool.checkout(&a, Protocol::Http2, Shared, &there, 0, &end)).await;
        assert!(matches!(other, Some(Ok(Checkout::Dial(_)))));
    });
    drop(first);
}

/// A connection stays with the runtime that runs it, and gives way there
/// like any other when its room is needed.
#[test]
fn a_connection_is_not_shared_between_runtimes() {
    let mut cfg = Config::default();
    cfg.limits.connections = 1;
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let [one, two] = [(); 2].map(|()| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    });
    let ((here, end), (there, late)) = (
        one.block_on(async { (home(), deadline()) }),
        two.block_on(async { (home(), deadline()) }),
    );
    one.block_on(async {
        let Checkout::Dial(ticket) = pool
            .checkout(&a, Protocol::Http1, Shared, &here, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
        let connected = ticket.connected(transport, &settings(&cfg), end.clock());
        drop(connected.unwrap());
    });
    let mut other = std::pin::pin!(granted(pool.checkout(
        &a,
        Protocol::Http1,
        Shared,
        &there,
        0,
        &late
    )));
    two.block_on(async {
        // Not reused. It was evicted, and its slot is not back yet.
        assert!(poll_once(&mut other).await.is_none());
    });
    one.block_on(tokio::task::yield_now());
    two.block_on(async {
        assert!(matches!(other.await, Ok(Checkout::Dial(..))));
    });
}

/// Two callers after one eviction: the first gets the slot, and the other
/// learns at once that there is none.
#[tokio::test]
async fn a_slot_goes_to_the_caller_that_made_room_for_it() {
    // With room for one origin it is that which is evicted.
    for origins in [3, 1] {
        let mut cfg = Config::default();
        cfg.limits.connections = 1;
        cfg.limits.origins = origins;
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let (a, b) = (key("a.test"), key("b.test"));
        let c = if origins == 1 { &b } else { &key("c.test") };
        let home = home();
        let end = deadline();
        let Checkout::Dial(ticket) = pool
            .checkout(&a, Protocol::Http1, Shared, &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
        let connected = ticket.connected(transport, &settings(&cfg), end.clock());
        drop(connected.unwrap());
        let mut first = std::pin::pin!(granted(pool.checkout(
            &b,
            Protocol::Http1,
            Shared,
            &home,
            0,
            &end
        )));
        assert!(poll_once(&mut first).await.is_none());
        for gone in [false, true] {
            if gone {
                // The evicted connection's pump runs and returns the slot.
                tokio::task::yield_now().await;
            }
            let second = poll_once(pool.checkout(c, Protocol::Http1, Shared, &home, 0, &end)).await;
            let refused = second.expect("a wait nothing can end").err();
            assert_eq!(
                refused.unwrap().kind(),
                ErrorKind::PoolFull(PoolLimit::Connections)
            );
        }
        assert!(matches!(first.await, Ok(Checkout::Dial(..))));
    }
}

/// A caller that waits behind the gate can go on as soon as that opens.
#[tokio::test]
async fn a_cancelled_dial_gives_up_its_slot_before_the_gate() {
    struct Behind {
        slots: Arc<Slots>,
        room: std::sync::OnceLock<bool>,
    }
    impl std::task::Wake for Behind {
        fn wake(self: Arc<Self>) {
            self.room.get_or_init(|| self.slots.claim().is_some());
        }
    }
    let mut cfg = Config::default();
    cfg.limits.connections = 1;
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let (a, b) = (key("a.test"), key("b.test"));
    let home = home();
    let end = deadline();
    let Checkout::Dial(ticket) = pool
        .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
        .await
        .unwrap()
    else {
        panic!()
    };
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
    let connected = ticket.connected(transport, &settings(&cfg), end.clock());
    drop(connected.unwrap());
    let mut first = Box::pin(granted(pool.checkout(
        &b,
        Protocol::Http2,
        Shared,
        &home,
        0,
        &end,
    )));
    assert!(poll_once(&mut first).await.is_none(), "waits for the slot");
    let behind = Arc::new(Behind {
        slots: Arc::clone(&pool.slots),
        room: std::sync::OnceLock::new(),
    });
    let mut second = Box::pin(pool.checkout(&b, Protocol::Http2, Shared, &home, 0, &end));
    let waker = Arc::clone(&behind).into();
    let polled = second.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(polled.is_pending(), "waits for the gate");
    drop(first);
    assert_eq!(behind.room.get(), Some(&true));
    assert!(matches!(second.await, Ok(Checkout::Dial(..))));
}

/// The caller whose dial it was hears nothing of it, and the one behind has its turn.
#[tokio::test]
async fn a_waker_that_panics_at_the_gate_keeps_nobody_out() {
    #[derive(Default)]
    struct Woken(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, SeqCst);
        }
    }
    let pool = Pool::new(&Config::default(), ClientPurpose::Application);
    let (a, home, end) = (key("a.test"), home(), deadline());
    let checkout = || Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
    let dial = checkout().await.unwrap();
    let (mut second, mut third) = (checkout(), checkout());
    let (waker, worst) = crate::testing::Worst::new();
    let polled = second.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(polled.is_pending());
    straumr_base::panics::discard(waker);
    let woken = Arc::new(Woken::default());
    let waker = Arc::clone(&woken).into();
    let mut cx = Context::from_waker(&waker);
    assert!(third.as_mut().poll(&mut cx).is_pending());
    drop(dial);
    assert_eq!(worst.counts().0, 1);
    assert!(!woken.0.load(SeqCst), "one at a time");
    drop(second);
    assert_eq!(worst.counts(), (1, 1));
    assert!(woken.0.load(SeqCst));
    let polled = third.as_mut().poll(&mut cx);
    assert!(matches!(polled, Poll::Ready(Ok(Checkout::Dial(_)))));
}

#[tokio::test]
async fn a_panic_with_the_pool_costs_nobody_else_a_connection() {
    let mut cfg = Config::default();
    cfg.limits.connections = 1;
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let (a, home, end) = (key("a.test"), home(), deadline());
    let checkout = || pool.checkout(&a, Protocol::Http1, Shared, &home, 0, &end);
    let Checkout::Dial(ticket) = checkout().await.unwrap() else {
        panic!()
    };
    let panics = std::panic::AssertUnwindSafe(|| {
        let _origins = pool.lock();
        panic!("with the lock");
    });
    assert!(std::panic::catch_unwind(panics).is_err());
    // It cleans up after itself, and its place is there for the next.
    ticket.failed(Error::new(ErrorKind::Connect));
    assert!(matches!(checkout().await, Ok(Checkout::Dial(_))));
}

/// A connector's error can hold anything, also something that sends a
/// request to the same origin when it is dropped.
#[tokio::test]
async fn a_dial_error_drops_with_the_gate_open_as_soon_as_nobody_waits() {
    struct Late {
        pool: Arc<Pool>,
        key: Arc<url::Origin>,
        open: Arc<std::sync::OnceLock<bool>>,
    }
    impl std::fmt::Debug for Late {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Late")
        }
    }
    impl std::fmt::Display for Late {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("late")
        }
    }
    impl std::error::Error for Late {}
    impl Drop for Late {
        fn drop(&mut self) {
            // The topology lock, the gate and the only slot must
            // all be free before the connector's error is dropped.
            self.open.get_or_init(|| {
                if self.pool.origins.try_lock().is_none() {
                    return false;
                }
                let home = home();
                let route = Wanted { key: RouteKey(Shared, home.id()), preferred: Protocol::Http2, after: 0 };
                let entered = self.pool.enter(&self.key, route, &home, Instant::now(), &mut None);
                matches!(entered, Ok(Entered::Ahead(Checkout::Dial(ticket))) if ticket.slot.granted())
            });
        }
    }
    for replaced in [true, false] {
        let mut cfg = Config::default();
        cfg.limits.origins = 1;
        cfg.limits.connections = 1;
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let late = |key, open| Late {
            pool: Arc::clone(&pool),
            key,
            open,
        };
        let (a, b) = (key("a.test"), key("b.test"));
        let home = home();
        let end = deadline();
        let open = Arc::default();
        let next = if replaced { &a } else { &b };
        let Checkout::Dial(ticket) = pool
            .checkout(&a, Protocol::Http2, Shared, &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let error = Error::with_source(ErrorKind::Connect, late(Arc::clone(&a), Arc::clone(&open)));
        let mut waiter = Box::pin(pool.checkout(&a, Protocol::Http2, Shared, &home, 0, &end));
        assert!(poll_once(&mut waiter).await.is_none());
        ticket.failed(error);
        assert!(open.get().is_none(), "the waiter still needs the error");
        let shared = waiter.await.err().unwrap();
        assert_eq!(shared.kind(), ErrorKind::Connect);
        drop(shared);
        // No subsequent failure or eviction should be needed to free it.
        assert_eq!(open.get(), Some(&true));
        let Checkout::Dial(ticket) = pool
            .checkout(next, Protocol::Http2, Shared, &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        // Without a waiter the error must also outlive the gate.
        let open = Arc::default();
        let late = late(Arc::clone(next), Arc::clone(&open));
        ticket.failed(Error::with_source(ErrorKind::Connect, late));
        assert_eq!(open.get(), Some(&true));
    }
}

// A current-thread runtime keeps the in-memory pump parked until this
// task yields. It will release its permit as soon as eviction wakes it.
#[tokio::test]
async fn checkin_reuses_only_matching_partitions_and_releases_idle_capacity() {
    for (origins, per_host, same_host) in [(1, 1, false), (2, 1, true), (2, 2, false)] {
        let mut cfg = Config {
            max_connections_per_host: per_host,
            ..Config::default()
        };
        cfg.limits.origins = origins;
        cfg.limits.connections = 1;
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let (a, b) = (key("a.test"), key("b.test"));
        let home = home();
        let end = deadline();
        let path = || Path("/a".into());
        let Checkout::Dial(ticket) = pool
            .checkout(&a, Protocol::Http1, path(), &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
        let reservation = ticket
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let other = if same_host { &a } else { &b };
        let err = pool
            .checkout(other, Protocol::Http1, Shared, &home, 0, &end)
            .await
            .err()
            .unwrap();
        assert_eq!(
            err.kind(),
            ErrorKind::PoolFull(if origins == 1 {
                PoolLimit::Origins
            } else if same_host {
                PoolLimit::ConnectionsPerHost
            } else {
                PoolLimit::Connections
            })
        );
        drop(reservation);
        let Checkout::Reused(reused) = pool
            .checkout(&a, Protocol::Http1, path(), &home, 0, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        drop(reused);
        assert!(matches!(
            pool.checkout(other, Protocol::Http1, Shared, &home, 0, &end)
                .await,
            Ok(Checkout::Dial(..))
        ));
    }
}
