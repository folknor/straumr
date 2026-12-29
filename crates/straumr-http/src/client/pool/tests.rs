use super::*;
use crate::limits::EXCESS_TIME;
use RoutePartition::{Chosen, Shared};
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
fn two_ways() -> [RouteId; 2] {
    [(); 2].map(|()| RouteId::new())
}
/// With the slot too, which the dial would wait for.
async fn granted(checkout: impl Future<Output = Result<Checkout>>) -> Result<Checkout> {
    let checkout = checkout.await?;
    if let Checkout::Dial(ticket) = &checkout {
        ticket.slot().await?;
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
    let checkout = || pool.test_checkout(&a, Protocol::Http1, Shared, &home, None, &end);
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
    let checkout = || pool.test_checkout(&a, Protocol::Http1, Shared, &home, None, &end);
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
    for route in two_ways().map(Chosen) {
        let Checkout::Dial(ticket) = pool
            .test_checkout(&a, Protocol::Http1, route, &home, None, &end)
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
    paused::pass(EXCESS_TIME / 2).await;
    for peer in [&mut one, &mut two] {
        assert!(poll_once(peer.read(&mut buf)).await.is_none());
    }
    paused::pass(EXCESS_TIME).await;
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
        .test_checkout(&a, Protocol::Http1, Shared, &home, None, &end)
        .await
        .unwrap();
    for (k, limit) in [
        (&a, PoolLimit::ConnectionsPerHost),
        (&b, PoolLimit::Connections),
    ] {
        assert_eq!(
            pool.test_checkout(k, Protocol::Http1, Shared, &home, None, &end)
                .await
                .err()
                .unwrap()
                .kind(),
            ErrorKind::PoolFull(limit)
        );
    }
    drop(dial);
    assert!(matches!(
        pool.test_checkout(&a, Protocol::Http1, Shared, &home, None, &end)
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
        .test_checkout(&a, Protocol::Http1, Shared, &home, None, &end)
        .await
        .unwrap();
    let second = pool
        .test_checkout(&b, Protocol::Http1, Shared, &home, None, &end)
        .await
        .unwrap();
    assert_eq!(
        pool.test_checkout(&c, Protocol::Http1, Shared, &home, None, &end)
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::PoolFull(PoolLimit::Origins)
    );
    drop((first, second));
    drop(
        pool.test_checkout(&a, Protocol::Http1, Shared, &home, None, &end)
            .await
            .unwrap(),
    );
    drop(
        pool.test_checkout(&c, Protocol::Http1, Shared, &home, None, &end)
            .await
            .unwrap(),
    );
    let origins = pool.lock();
    assert!(origins.contains_key(&a) && origins.contains_key(&c));
    assert!(!origins.contains_key(&b));
}

#[tokio::test(start_paused = true)]
async fn a_held_dial_has_bounded_waiters_and_cancellation_reclaims_admission() {
    let mut cfg = Config::default();
    cfg.limits.pending_dials = 1;
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let [way, _] = two_ways();
    let checkout =
        || pool.test_checkout(&a, Protocol::Http2, Chosen(way.clone()), &home, None, &end);
    let Checkout::Dial(ticket) = checkout().await.unwrap() else {
        panic!()
    };
    let mut waiter = Box::pin(checkout());
    assert!(poll_once(&mut waiter).await.is_none());
    assert_eq!(
        checkout().await.err().unwrap().kind(),
        ErrorKind::PoolFull(PoolLimit::PendingDials)
    );
    drop(waiter);
    let mut next = Box::pin(checkout());
    assert!(poll_once(&mut next).await.is_none());
    ticket.failed(Error::new(ErrorKind::Connect));
    assert_eq!(next.await.err().unwrap().kind(), ErrorKind::Connect);
    assert_eq!(pool.pending.load(SeqCst), 1);
}

/// The time stands still, so all of it happens at one instant.
#[tokio::test(start_paused = true)]
async fn h2_waiters_share_only_overlapping_failures_in_their_partition() {
    let cfg = Config::default();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let [way, other] = two_ways();
    let path = || Chosen(way.clone());
    let Checkout::Dial(ticket) = pool
        .test_checkout(&a, Protocol::Http2, path(), &home, None, &end)
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut waiter =
        std::pin::pin!(pool.test_checkout(&a, Protocol::Http2, path(), &home, None, &end));
    assert!(poll_once(&mut waiter).await.is_none());
    let expired = end.within(Duration::ZERO);
    assert_eq!(
        pool.test_checkout(&a, Protocol::Http2, path(), &home, None, &expired)
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::ConnectTimeout
    );
    ticket.failed(Error::new(ErrorKind::Connect));
    assert_eq!(waiter.await.err().unwrap().kind(), ErrorKind::Connect);
    assert!(matches!(
        pool.test_checkout(&a, Protocol::Http2, Chosen(other), &home, None, &end)
            .await,
        Ok(Checkout::Dial(..))
    ));
    assert!(matches!(
        pool.test_checkout(&a, Protocol::Http2, path(), &home, None, &end)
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
    let [one, two] = two_ways();
    let checkout = |way: &RouteId| {
        pool.test_checkout(&a, Protocol::Http2, Chosen(way.clone()), &home, None, &end)
    };
    let Checkout::Dial(first) = checkout(&one).await.unwrap() else {
        panic!()
    };
    let mut same = std::pin::pin!(checkout(&one));
    assert!(poll_once(&mut same).await.is_none());
    // These routes cannot share a connection, so neither waits for
    // the other. Let both fail before the waiter runs.
    let Checkout::Dial(second) = checkout(&two).await.unwrap() else {
        panic!()
    };
    first.failed(Error::new(ErrorKind::Connect));
    second.failed(Error::new(ErrorKind::Proxy));
    // Even a fresh dial of the same route cannot hold up the answer.
    let again = checkout(&one).await.unwrap();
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
    let [one, two] = two_ways();
    let checkout = |way: &RouteId| {
        pool.test_checkout(&a, Protocol::Http2, Chosen(way.clone()), &home, None, &end)
    };
    let Checkout::Dial(first) = checkout(&one).await.unwrap() else {
        panic!()
    };
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
    let held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let Checkout::Dial(next) = checkout(&two).await.unwrap() else {
        panic!()
    };
    let mut waiter = std::pin::pin!(checkout(&two));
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
    let checkout = || Box::pin(pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end));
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
    let checkout = || Box::pin(pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let mut parked = checkout();
    assert!(poll_once(&mut parked).await.is_none());
    let waiter = tokio::spawn({
        let (pool, a, home, end) = (Arc::clone(&pool), Arc::clone(&a), home.clone(), end.clone());
        async move {
            pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end)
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
    let checkout = || pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end);
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
    let _held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let route = RouteKey(Shared, home.id());
    let waiting = pool.lock().get_mut(&a).unwrap().waiting(&route, pool.turn);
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
    let checkout = || Box::pin(pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end));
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
            .test_checkout(&a, Protocol::Http2, Shared, &home, None, &end)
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
            .test_checkout(&a, Protocol::Http2, Shared, &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let Checkout::Dial(stalled) = pool
            .test_checkout(&a, Protocol::Http2, Shared, &home, None, &end)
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
                        .test_checkout(&a, Protocol::Http2, Shared, &home, None, &end)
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
    let checkout = || Box::pin(pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end));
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
            |after| Box::pin(pool.test_checkout(&a, Protocol::Http2, Shared, &home, after, &end));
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
        let old = connected(checkout(None).await.unwrap(), protocol);
        drop(old);
        let after = pool.lost();
        let mut first = checkout(Some(after));
        let dial = poll_once(&mut first).await.expect("nothing to wait for");
        let mut second = checkout(Some(after));
        assert!(poll_once(&mut second).await.is_none());
        let held = connected(dial.unwrap(), Protocol::Http2);
        // There is no place for it, so it dials, and that hangs.
        let stalled = second.await.unwrap();
        assert!(matches!(stalled, Checkout::Dial(_)));
        let mut third = checkout(Some(after));
        assert!(poll_once(&mut third).await.is_none());
        let Checkout::Reused(before) = checkout(None).await.unwrap() else {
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
async fn a_connection_over_the_idle_limit_is_there_for_callers_that_wait() {
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        Takes,
        GateOpens,
        DialFails,
        GivesUp,
    }
    use Then::*;
    for then in [Takes, GateOpens, DialFails, GivesUp] {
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
        let [idle, way] = two_ways();
        let checkout = |way: &RouteId| {
            Box::pin(pool.test_checkout(
                &a,
                Protocol::Http2,
                Chosen(way.clone()),
                &home,
                None,
                &end,
            ))
        };
        let mut held = Vec::new();
        let mut peers = Vec::new();
        for way in [&idle, &way] {
            let Checkout::Dial(ticket) = checkout(way).await.unwrap() else {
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
        let Checkout::Dial(stalled) = checkout(&way).await.unwrap() else {
            panic!()
        };
        let mut waiter = checkout(&way);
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
            GivesUp => {
                release.await;
                drop(waiter);
                assert_eq!(open(), 2);
                paused::pass(EXCESS_TIME * 2).await;
                assert_eq!(open(), 1, "nobody needs it any more");
                continue;
            }
        };
        assert!(matches!(taken, Ok(Checkout::Reused(_))));
        assert_eq!(open(), 2);
        drop(taken);
        paused::pass(EXCESS_TIME * 2).await;
        assert_eq!(open(), 1);
    }
}

/// A connection that is to go in a moment gives way before one that is kept, also one of
/// another origin.
#[tokio::test]
async fn an_excess_connection_is_the_first_to_give_way() {
    for same_host in [true, false] {
        let mut cfg = Config {
            max_connections_per_host: if same_host { 2 } else { 9 },
            idle_pool: Some(IdlePool {
                timeout: NonZeroDuration::new(Duration::MAX).unwrap(),
                max_per_host: NonZeroUsize::new(1).unwrap(),
            }),
            ..Config::default()
        };
        cfg.limits.connections = 6;
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let (home, end) = (home(), deadline());
        // The order of the origins is another each time, and that of the connections is that of
        // their dials.
        let hosts = ["a.test", "b.test", "c.test", "d.test"].map(key);
        for (i, host) in hosts.iter().enumerate() {
            let excess = i >= 2;
            let mut held = Vec::new();
            for _ in 0..=usize::from(excess) {
                let route = Chosen(RouteId::new());
                let checkout = pool.test_checkout(host, Protocol::Http1, route, &home, None, &end);
                let Checkout::Dial(ticket) = checkout.await.unwrap() else {
                    panic!()
                };
                let io = futures_lite::io::Cursor::new(Vec::new());
                let transport = Transport::origin(io, Protocol::Http1);
                held.push(ticket.connected(transport, &settings(&cfg), end.clock()));
            }
            // The first keeps its place, or the second does.
            if excess && i % 2 == 0 {
                held.reverse();
            }
            drop(held);
        }
        let left = |pool: &Pool| {
            let origins = pool.lock();
            hosts.each_ref().map(|host| origins[host].connections.len())
        };
        let wanted = if same_host { &hosts[3] } else { &key("e.test") };
        let mut dials = Vec::new();
        for _ in 0..if same_host { 1 } else { 2 } {
            let route = Chosen(RouteId::new());
            let checkout = pool.test_checkout(wanted, Protocol::Http1, route, &home, None, &end);
            dials.push(checkout.await.unwrap());
        }
        assert_eq!(left(&pool), [1, 1, if same_host { 2 } else { 1 }, 1]);
        let origins = pool.lock();
        for host in &hosts[..2] {
            assert!(!origins[host].connections[0].entry.leaving());
        }
        for host in &hosts[2..] {
            let mut of = origins[host].connections.iter();
            assert_eq!(of.any(|c| c.entry.excess()), same_host && *host == hosts[2]);
        }
    }
}

/// The connection is offered to one of them after the other, and may be gone before the last has
/// its turn. That one dials then.
#[tokio::test(start_paused = true)]
async fn callers_that_are_parked_cost_the_last_no_more_than_their_turns() {
    for turn in [OFFER_TIME, Duration::from_millis(43)] {
        parked_turns(turn).await;
    }
}
async fn parked_turns(turn: Duration) {
    const PARKED: u32 = 25;
    let mut cfg = Config {
        idle_pool: Some(IdlePool {
            timeout: NonZeroDuration::new(Duration::MAX).unwrap(),
            max_per_host: NonZeroUsize::new(1).unwrap(),
        }),
        ..Config::default()
    };
    cfg.limits.h2_streams = 1;
    let mut pool = Pool::new(&cfg, ClientPurpose::Application);
    Arc::get_mut(&mut pool).unwrap().turn = turn;
    let (a, home) = (key("a.test"), home());
    let end = Cutoff::after(Driver::Tokio.clock(), Duration::from_secs(60));
    let [idle, way] = two_ways();
    let checkout = |way: &RouteId| {
        Box::pin(pool.test_checkout(&a, Protocol::Http2, Chosen(way.clone()), &home, None, &end))
    };
    let mut held = Vec::new();
    let mut peers = Vec::new();
    for way in [&idle, &way] {
        let Checkout::Dial(ticket) = checkout(way).await.unwrap() else {
            panic!()
        };
        let (io, peer) = tokio::io::duplex(4096);
        let io = tokio_util::compat::TokioAsyncReadCompatExt::compat(io);
        let transport = Transport::origin(io, Protocol::Http2);
        let connected = ticket.connected(transport, &settings(&cfg), end.clock());
        held.push(connected.unwrap());
        peers.push(peer);
    }
    let _stalled = checkout(&way).await.unwrap();
    let mut parked = Vec::new();
    for _ in 0..PARKED {
        let mut caller = checkout(&way);
        assert!(poll_once(&mut caller).await.is_none());
        parked.push(caller);
    }
    let last = checkout(&way);
    drop(held);
    assert!(turn * PARKED > EXCESS_TIME);
    drop(_stalled);
    let got = paused::within(turn * (PARKED + 5), last).await;
    assert!(
        got.expect("it waits for somebody who is not polled")
            .is_ok()
    );
}

/// Callers can wait before there is a connection. The one that is dialed
/// then can be free again before any of them has looked.
#[tokio::test]
async fn a_new_connection_over_the_idle_limit_is_there_for_who_waits() {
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
    let [idle, way] = two_ways();
    let checkout = |way: &RouteId| {
        Box::pin(pool.test_checkout(&a, Protocol::Http2, Chosen(way.clone()), &home, None, &end))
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
    drop(connected(checkout(&idle).await.unwrap()));
    let dial = checkout(&way).await.unwrap();
    let mut waiter = checkout(&way);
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
        .test_checkout(&a, Protocol::Http2, Shared, &home, None, &end)
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut waiter =
        std::pin::pin!(pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end));
    assert!(poll_once(&mut waiter).await.is_none());
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
    let reservation = ticket
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    assert!(matches!(waiter.await, Ok(Checkout::Reused(_))));
    drop(reservation);
}

/// Nobody waits for a dial that was to bring HTTP/1. If a connector returns HTTP/2 all
/// the same, that connection is shared like any other.
#[tokio::test]
async fn an_unasked_h2_connection_is_shared_but_its_dial_is_not() {
    let cfg = Config::default();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout = || Box::pin(pool.test_checkout(&a, Protocol::Http1, Shared, &home, None, &end));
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

/// No other request can use its connection, so nobody waits for the dial of
/// another or is told of its failure. The limits hold all the same.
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
    let checkout = || Box::pin(pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end));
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
        .block_on(pool.test_checkout(&a, Protocol::Http2, Shared, &here, None, &end))
        .unwrap();
    two.block_on(async {
        let there = home();
        let end = deadline();
        let other =
            poll_once(pool.test_checkout(&a, Protocol::Http2, Shared, &there, None, &end)).await;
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
            .test_checkout(&a, Protocol::Http1, Shared, &here, None, &end)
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
    let mut other = std::pin::pin!(granted(pool.test_checkout(
        &a,
        Protocol::Http1,
        Shared,
        &there,
        None,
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
            .test_checkout(&a, Protocol::Http1, Shared, &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let transport =
            Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http1);
        let connected = ticket.connected(transport, &settings(&cfg), end.clock());
        drop(connected.unwrap());
        let mut first = std::pin::pin!(granted(pool.test_checkout(
            &b,
            Protocol::Http1,
            Shared,
            &home,
            None,
            &end
        )));
        assert!(poll_once(&mut first).await.is_none());
        for gone in [false, true] {
            if gone {
                // The evicted connection's pump runs and returns the slot.
                tokio::task::yield_now().await;
            }
            let second =
                poll_once(pool.test_checkout(c, Protocol::Http1, Shared, &home, None, &end)).await;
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
        .test_checkout(&a, Protocol::Http2, Shared, &home, None, &end)
        .await
        .unwrap()
    else {
        panic!()
    };
    let transport = Transport::origin(futures_lite::io::Cursor::new(Vec::new()), Protocol::Http2);
    let connected = ticket.connected(transport, &settings(&cfg), end.clock());
    drop(connected.unwrap());
    let mut first = Box::pin(granted(pool.test_checkout(
        &b,
        Protocol::Http2,
        Shared,
        &home,
        None,
        &end,
    )));
    assert!(poll_once(&mut first).await.is_none(), "waits for the slot");
    let behind = Arc::new(Behind {
        slots: Arc::clone(&pool.slots),
        room: std::sync::OnceLock::new(),
    });
    let mut second = Box::pin(pool.test_checkout(&b, Protocol::Http2, Shared, &home, None, &end));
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
    let checkout = || Box::pin(pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end));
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
    let checkout = || pool.test_checkout(&a, Protocol::Http1, Shared, &home, None, &end);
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
                let route = Wanted { key: RouteKey(Shared, home.id()), preferred: Protocol::Http2, after: None };
                let entered = self.pool.enter(&self.key, route, None, &home, Instant::now(), &mut None);
                matches!(entered, Ok(Entered::Ahead(Checkout::Dial(ticket))) if ticket.granted())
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
            .test_checkout(&a, Protocol::Http2, Shared, &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let error = Error::with_source(ErrorKind::Connect, late(Arc::clone(&a), Arc::clone(&open)));
        let mut waiter =
            Box::pin(pool.test_checkout(&a, Protocol::Http2, Shared, &home, None, &end));
        assert!(poll_once(&mut waiter).await.is_none());
        ticket.failed(error);
        assert!(open.get().is_none(), "the waiter still needs the error");
        let shared = waiter.await.err().unwrap();
        assert_eq!(shared.kind(), ErrorKind::Connect);
        drop(shared);
        // No subsequent failure or eviction should be needed to free it.
        assert_eq!(open.get(), Some(&true));
        let Checkout::Dial(ticket) = pool
            .test_checkout(next, Protocol::Http2, Shared, &home, None, &end)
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
        let [way, _] = two_ways();
        let path = || Chosen(way.clone());
        let Checkout::Dial(ticket) = pool
            .test_checkout(&a, Protocol::Http1, path(), &home, None, &end)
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
            .test_checkout(other, Protocol::Http1, Shared, &home, None, &end)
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
            .test_checkout(&a, Protocol::Http1, path(), &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        drop(reused);
        assert!(matches!(
            pool.test_checkout(other, Protocol::Http1, Shared, &home, None, &end)
                .await,
            Ok(Checkout::Dial(..))
        ));
    }
}

/// What a client does with the route of a path, on connections without a peer.
struct Ways {
    pool: Arc<Pool>,
    key: Arc<url::Origin>,
    home: Home,
    cfg: Config,
    clock: Arc<straumr_test_support::HandClock>,
    end: Cutoff,
}
impl Ways {
    fn new(cfg: Config) -> Self {
        let clock = straumr_test_support::HandClock::new();
        Self {
            pool: Pool::new(&cfg, ClientPurpose::Application),
            key: key("a.test"),
            home: home(),
            end: Cutoff::after(clock.handle(), Duration::MAX),
            clock,
            cfg,
        }
    }
    fn recall(&self, path: &str, after: Option<Stamp>) -> Recalled {
        let (key, home, end) = (&self.key, &self.home, &self.end);
        let recalled = self
            .pool
            .recall(key, Protocol::Http1, path.into(), home, after, end);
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
        self.pool.learn(origin, asked, way, used, self.clock.now());
    }
    /// A connection that goes this way, and is idle from then on.
    async fn open(&self, way: &RouteId) {
        let route = Chosen(way.clone());
        let checkout = self.pool.test_checkout(
            &self.key,
            Protocol::Http1,
            route,
            &self.home,
            None,
            &self.end,
        );
        let Checkout::Dial(ticket) = checkout.await.unwrap() else {
            panic!()
        };
        let io = futures_lite::io::Cursor::new(Vec::new());
        let transport = Transport::origin(io, Protocol::Http1);
        let settings = settings(&self.cfg);
        drop(ticket.connected(transport, &settings, self.end.clock()));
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
    ways.pool
        .lock()
        .get_mut(&ways.key)
        .unwrap()
        .connections
        .clear();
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
        let way = Way {
            partition: Chosen(way.clone()),
            asked: Some(asked),
        };
        let (key, home, end) = (&ways.key, &ways.home, &ways.end);
        let checkout = ways
            .pool
            .test_checkout(key, Protocol::Http1, way, home, None, end);
        checkout.await.err().map(|e| e.kind())
    };
    let [one, two] = two_ways();
    let ways = Ways::new(Config {
        max_connections_per_host: 1,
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
    let way = Way {
        partition: Chosen(one.clone()),
        asked: Some(last),
    };
    let late = ways.end.within(Duration::ZERO);
    let late = ways
        .pool
        .test_checkout(&ways.key, Protocol::Http1, way, &ways.home, None, &late);
    assert_eq!(late.await.err().unwrap().kind(), ErrorKind::ConnectTimeout);
    assert!(ways.known_way("/a") == Some(one.clone()));

    // There is not even room for the origin.
    let mut cfg = Config::default();
    cfg.limits.origins = 1;
    let ways = Ways::new(cfg);
    let other = key("b.test");
    let dial =
        ways.pool
            .test_checkout(&other, Protocol::Http1, Shared, &ways.home, None, &ways.end);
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
        cfg.limits.origins = 1;
        let ways = Ways::new(cfg);
        let [one, two] = two_ways();
        let old = ways.ask("/a");
        ways.open(&one).await;
        ways.learn(ways.ask("/a"), &two);
        if whole_origin {
            let other = key("b.test");
            let dial = ways.pool.test_checkout(
                &other,
                Protocol::Http1,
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
    let timeout = ways.cfg.idle_pool.unwrap().timeout.get();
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

impl From<RoutePartition> for Way {
    fn from(partition: RoutePartition) -> Self {
        Self {
            partition,
            asked: None,
        }
    }
}

impl Pool {
    fn test_checkout<'a>(
        self: &'a Arc<Self>,
        key: &'a Arc<url::Origin>,
        preferred: Protocol,
        way: impl Into<Way>,
        home: &'a Home,
        after: Option<Stamp>,
        deadline: &'a Cutoff,
    ) -> impl Future<Output = Result<Checkout>> + 'a {
        self.checkout(key, preferred, way.into(), home, after, deadline)
    }
}
#[test]
fn observing_the_pending_count_does_not_occupy_a_dial() {
    let mut origin = Origin::new(session::Sequence::default().issue(), 1);
    let observer = Arc::clone(&origin.pending);
    let dial = origin.begin_dial();
    assert_eq!(origin.dialing(), 1);
    drop(dial);
    assert_eq!(origin.dialing(), 0);
    assert_eq!(observer.load(SeqCst), 0);
}

#[tokio::test]
async fn eviction_in_another_origin_can_require_a_fresh_lookup() {
    let ways = Ways::new(Config::default());
    let other = Ways {
        key: key("b.test"),
        pool: ways.pool.clone(),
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
