use super::*;
use straumr_base::time::Timeout;

#[tokio::test]
async fn checkout_observes_idle_expiry_before_the_pump_runs() {
    use tokio_util::compat::TokioAsyncReadCompatExt;

    let cfg = Config {
        max_connections_per_host: crate::ConnectionsPerHost::new(1).unwrap(),
        ..Config::default()
    };
    let timeout = cfg
        .idle_pool
        .unwrap()
        .timeout
        .get()
        .expect("finite test budget");
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let clock = straumr_test_support::HandClock::new();
    let end = Cutoff::after(clock.handle(), Timeout::Off);
    let checkout = || pool.test_checkout(&a, HttpProtocol::Http1, Shared, &home, None, &end);
    let Checkout::Dial(ticket) = checkout().await.unwrap() else {
        panic!()
    };
    let (io, _peer) = tokio::io::duplex(4096);
    let transport = Transport::origin(io.compat(), HttpProtocol::Http1);
    drop(
        ticket
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap(),
    );
    tokio::task::yield_now().await;
    assert!(clock.waiting(straumr_test_support::Wait::One(timeout)));
    clock.slip(timeout);
    assert!(matches!(checkout().await, Ok(Checkout::Dial(_))));
}

/// Its pump once woke every second to look at the time. Now it waits for the end of
/// its idle time alone, and time that passes before that costs nothing.
#[tokio::test]
async fn an_idle_connection_arms_no_new_timer() {
    use tokio_util::compat::TokioAsyncReadCompatExt;

    let cfg = Config::default();
    let timeout = cfg
        .idle_pool
        .unwrap()
        .timeout
        .get()
        .expect("finite test budget");
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let clock = straumr_test_support::HandClock::new();
    let end = Cutoff::after(clock.handle(), Timeout::Off);
    let checkout = || pool.test_checkout(&a, HttpProtocol::Http1, Shared, &home, None, &end);
    let Checkout::Dial(ticket) = checkout().await.unwrap() else {
        panic!()
    };
    let (io, _peer) = tokio::io::duplex(4096);
    let transport = Transport::origin(io.compat(), HttpProtocol::Http1);
    let used = ticket.connected(transport, &settings(&cfg), end.clock());
    drop(used.unwrap());
    let settle = async || {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    };
    settle().await;
    assert!(clock.waiting(straumr_test_support::Wait::One(timeout)));
    let (made, step) = (clock.mark(), Duration::from_millis(1100));
    for steps in 1..=3 {
        clock.advance(step);
        settle().await;
        assert_eq!(clock.mark(), made, "after {steps} steps");
        assert!(clock.waiting(straumr_test_support::Wait::One(timeout - step * steps)));
    }
    assert!(matches!(checkout().await, Ok(Checkout::Reused(_))));
}

#[tokio::test(start_paused = true)]
async fn idle_limit_retires_excess_without_another_checkout() {
    use tokio::io::AsyncReadExt;
    use tokio_util::compat::TokioAsyncReadCompatExt;

    let cfg = Config {
        idle_pool: Some(IdlePool {
            timeout: Timeout::Off,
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
            .test_checkout(&a, HttpProtocol::Http1, route, &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let (io, peer) = tokio::io::duplex(4096);
        let transport = Transport::origin(io.compat(), HttpProtocol::Http1);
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
async fn origin_limit_evicts_only_the_oldest_eligible_origin() {
    let mut cfg = Config::default();
    cfg.limits.origins = crate::OriginCount::new(2).unwrap();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let (a, b, c) = (key("a.test"), key("b.test"), key("c.test"));
    let home = home();
    let end = deadline();
    let first = pool
        .test_checkout(&a, HttpProtocol::Http1, Shared, &home, None, &end)
        .await
        .unwrap();
    let second = pool
        .test_checkout(&b, HttpProtocol::Http1, Shared, &home, None, &end)
        .await
        .unwrap();
    assert_eq!(
        pool.test_checkout(&c, HttpProtocol::Http1, Shared, &home, None, &end)
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::PoolFull(PoolLimit::Origins)
    );
    drop((first, second));
    drop(
        pool.test_checkout(&a, HttpProtocol::Http1, Shared, &home, None, &end)
            .await
            .unwrap(),
    );
    drop(
        pool.test_checkout(&c, HttpProtocol::Http1, Shared, &home, None, &end)
            .await
            .unwrap(),
    );
    let origins = pool.lock();
    assert!(origins.contains_key(&a) && origins.contains_key(&c));
    assert!(!origins.contains_key(&b));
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
                timeout: Timeout::Off,
                max_per_host: NonZeroUsize::new(1).unwrap(),
            }),
            ..Config::default()
        };
        cfg.limits.h2_streams(crate::StreamCount(1)).unwrap();
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let [idle, way] = two_ways();
        let checkout = |way: &RouteId| {
            Box::pin(pool.test_checkout(
                &a,
                HttpProtocol::Http2,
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
                HttpProtocol::Http2,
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
                let error = Error::from(crate::ConnectError::new(crate::ConnectReason::Other));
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
            max_connections_per_host: crate::ConnectionsPerHost::new(if same_host { 2 } else { 9 })
                .unwrap(),
            idle_pool: Some(IdlePool {
                timeout: Timeout::Off,
                max_per_host: NonZeroUsize::new(1).unwrap(),
            }),
            ..Config::default()
        };
        cfg.limits.connections = crate::ConnectionCount::new(6).unwrap();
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
                let checkout =
                    pool.test_checkout(host, HttpProtocol::Http1, route, &home, None, &end);
                let Checkout::Dial(ticket) = checkout.await.unwrap() else {
                    panic!()
                };
                let io = futures_lite::io::Cursor::new(Vec::new());
                let transport = Transport::origin(io, HttpProtocol::Http1);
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
            let checkout =
                pool.test_checkout(wanted, HttpProtocol::Http1, route, &home, None, &end);
            dials.push(checkout.await.unwrap());
        }
        assert_eq!(left(&pool), [1, 1, if same_host { 2 } else { 1 }, 1]);
        let origins = pool.lock();
        for host in &hosts[..2] {
            assert!(!origins[host].connections[0].entry.leaving());
        }
        for host in &hosts[2..] {
            let mut of = origins[host].connections.iter();
            assert_eq!(
                of.any(|c| c.entry.eviction() == scheduler::Eviction::Excess),
                same_host && *host == hosts[2]
            );
        }
    }
}

/// Callers can wait before there is a connection. The one that is dialed
/// then can be free again before any of them has looked.
#[tokio::test]
async fn a_new_connection_over_the_idle_limit_is_there_for_who_waits() {
    let cfg = Config {
        idle_pool: Some(IdlePool {
            timeout: Timeout::Off,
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
        Box::pin(pool.test_checkout(
            &a,
            HttpProtocol::Http2,
            Chosen(way.clone()),
            &home,
            None,
            &end,
        ))
    };
    let connected = |dial| {
        let Checkout::Dial(ticket) = dial else {
            panic!()
        };
        let transport = Transport::origin(
            futures_lite::io::Cursor::new(Vec::new()),
            HttpProtocol::Http2,
        );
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

// A current-thread runtime keeps the in-memory pump parked until this
// task yields. It will release its permit as soon as eviction wakes it.
#[tokio::test]
async fn checkin_reuses_only_matching_partitions_and_releases_idle_capacity() {
    for (origins, per_host, same_host) in [(1, 1, false), (2, 1, true), (2, 2, false)] {
        let mut cfg = Config {
            max_connections_per_host: crate::ConnectionsPerHost::new(per_host).unwrap(),
            ..Config::default()
        };
        cfg.limits.origins = crate::OriginCount::new(origins).unwrap();
        cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let (a, b) = (key("a.test"), key("b.test"));
        let home = home();
        let end = deadline();
        let [way, _] = two_ways();
        let path = || Chosen(way.clone());
        let Checkout::Dial(ticket) = pool
            .test_checkout(&a, HttpProtocol::Http1, path(), &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let transport = Transport::origin(
            futures_lite::io::Cursor::new(Vec::new()),
            HttpProtocol::Http1,
        );
        let reservation = ticket
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let other = if same_host { &a } else { &b };
        let err = pool
            .test_checkout(other, HttpProtocol::Http1, Shared, &home, None, &end)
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
            .test_checkout(&a, HttpProtocol::Http1, path(), &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        drop(reused);
        assert!(matches!(
            pool.test_checkout(other, HttpProtocol::Http1, Shared, &home, None, &end)
                .await,
            Ok(Checkout::Dial(..))
        ));
    }
}
