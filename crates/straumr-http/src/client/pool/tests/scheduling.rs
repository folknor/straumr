use super::*;

#[tokio::test]
async fn pending_dial_counts_against_host_and_global_limits_until_cancelled() {
    let mut cfg = Config {
        max_connections_per_host: crate::ConnectionsPerHost::new(1).unwrap(),
        ..Config::default()
    };
    cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let (a, b) = (key("a.test"), key("b.test"));
    let home = home();
    let end = deadline();
    let dial = pool
        .test_checkout(&a, HttpProtocol::Http1, Shared, &home, None, &end)
        .await
        .unwrap();
    for (k, limit) in [
        (&a, PoolLimit::ConnectionsPerHost),
        (&b, PoolLimit::Connections),
    ] {
        assert_eq!(
            pool.test_checkout(k, HttpProtocol::Http1, Shared, &home, None, &end)
                .await
                .err()
                .unwrap()
                .kind(),
            ErrorKind::PoolFull(limit)
        );
    }
    drop(dial);
    assert!(matches!(
        pool.test_checkout(&a, HttpProtocol::Http1, Shared, &home, None, &end)
            .await,
        Ok(Checkout::Dial(..))
    ));
}

#[tokio::test(start_paused = true)]
async fn a_held_dial_has_bounded_waiters_and_cancellation_reclaims_admission() {
    let mut cfg = Config::default();
    cfg.limits.pending_dials.0 = 1;
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let [way, _] = two_ways();
    let checkout = || {
        pool.test_checkout(
            &a,
            HttpProtocol::Http2,
            Chosen(way.clone()),
            &home,
            None,
            &end,
        )
    };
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
    ticket.failed(Error::from(crate::ConnectError::new(
        crate::ConnectReason::Other,
    )));
    assert_eq!(next.await.err().unwrap().kind(), ErrorKind::Connect);
    assert_eq!(pool.pending.available(), 1);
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
        .test_checkout(&a, HttpProtocol::Http2, path(), &home, None, &end)
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut waiter =
        std::pin::pin!(pool.test_checkout(&a, HttpProtocol::Http2, path(), &home, None, &end));
    assert!(poll_once(&mut waiter).await.is_none());
    let expired = end.within(Duration::ZERO);
    assert_eq!(
        pool.test_checkout(&a, HttpProtocol::Http2, path(), &home, None, &expired)
            .await
            .err()
            .unwrap()
            .kind(),
        ErrorKind::ConnectTimeout
    );
    ticket.failed(Error::from(crate::ConnectError::new(
        crate::ConnectReason::Other,
    )));
    assert_eq!(waiter.await.err().unwrap().kind(), ErrorKind::Connect);
    assert!(matches!(
        pool.test_checkout(&a, HttpProtocol::Http2, Chosen(other), &home, None, &end)
            .await,
        Ok(Checkout::Dial(..))
    ));
    assert!(matches!(
        pool.test_checkout(&a, HttpProtocol::Http2, path(), &home, None, &end)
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
        pool.test_checkout(
            &a,
            HttpProtocol::Http2,
            Chosen(way.clone()),
            &home,
            None,
            &end,
        )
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
    first.failed(Error::from(crate::ConnectError::new(
        crate::ConnectReason::Other,
    )));
    second.failed(Error::from(crate::ConnectError::new(
        crate::ConnectReason::Proxy,
    )));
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
        pool.test_checkout(
            &a,
            HttpProtocol::Http2,
            Chosen(way.clone()),
            &home,
            None,
            &end,
        )
    };
    let Checkout::Dial(first) = checkout(&one).await.unwrap() else {
        panic!()
    };
    let transport = Transport::origin(
        futures_lite::io::Cursor::new(Vec::new()),
        HttpProtocol::Http1,
    );
    let held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let Checkout::Dial(next) = checkout(&two).await.unwrap() else {
        panic!()
    };
    let mut waiter = std::pin::pin!(checkout(&two));
    assert!(poll_once(&mut waiter).await.is_none());
    next.failed(Error::from(crate::ConnectError::new(
        crate::ConnectReason::Other,
    )));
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
    let checkout =
        || Box::pin(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let mut waiters = [(); 2].map(|()| checkout());
    for waiter in &mut waiters {
        assert!(poll_once(waiter).await.is_none());
    }
    let transport = Transport::origin(
        futures_lite::io::Cursor::new(Vec::new()),
        HttpProtocol::Http1,
    );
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
    let checkout =
        || Box::pin(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let mut parked = checkout();
    assert!(poll_once(&mut parked).await.is_none());
    let waiter = tokio::spawn({
        let (pool, a, home, end) = (Arc::clone(&pool), Arc::clone(&a), home.clone(), end.clone());
        async move {
            pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end)
                .await
        }
    });
    tokio::task::yield_now().await;
    let transport = Transport::origin(
        futures_lite::io::Cursor::new(Vec::new()),
        HttpProtocol::Http1,
    );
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
    let checkout = || pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end);
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let transport = Transport::origin(
        futures_lite::io::Cursor::new(Vec::new()),
        HttpProtocol::Http2,
    );
    let _held = first
        .connected(transport, &settings(&cfg), end.clock())
        .unwrap();
    let route = RouteKey(Shared, home.id());
    let waiting = {
        let mut locked = pool.lock();
        locked
            .origins
            .get_mut(&a)
            .unwrap()
            .waiting(&route, pool.turn, &mut locked.retired)
    };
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
    cfg.limits.h2_streams(crate::StreamCount(1)).unwrap();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout =
        || Box::pin(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let (io, _peer) = tokio::io::duplex(4096);
    let transport = Transport::origin(
        tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
        HttpProtocol::Http2,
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
    second.failed(Error::from(crate::ConnectError::new(
        crate::ConnectReason::Other,
    )));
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
            max_connections_per_host: crate::ConnectionsPerHost::new(2).unwrap(),
            ..Config::default()
        };
        cfg.limits.h2_streams(crate::StreamCount(2)).unwrap();
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let a = key("a.test");
        let home = home();
        let end = Cutoff::after(
            Driver::Tokio.try_clock().unwrap(),
            straumr_base::time::Timeout::Off,
        );
        let Checkout::Dial(first) = pool
            .test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let (io, _peer) = tokio::io::duplex(4096);
        let transport = Transport::origin(
            tokio_util::compat::TokioAsyncReadCompatExt::compat(io),
            HttpProtocol::Http2,
        );
        let held = first
            .connected(transport, &settings(&cfg), end.clock())
            .unwrap();
        let Checkout::Reused(other) = pool
            .test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let Checkout::Dial(stalled) = pool
            .test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end)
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
                        .test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end)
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
    cfg.limits.h2_streams(crate::StreamCount(1)).unwrap();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout =
        || Box::pin(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end));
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
        HttpProtocol::Http2,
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
    for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
        let mut cfg = Config::default();
        cfg.limits.h2_streams(crate::StreamCount(1)).unwrap();
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let a = key("a.test");
        let home = home();
        let end = deadline();
        let checkout = |after| {
            Box::pin(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, after, &end))
        };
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
        let held = connected(dial.unwrap(), HttpProtocol::Http2);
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

/// The connection is offered to one of them after the other, and may be gone before the last has
/// its turn. That one dials then.
#[tokio::test(start_paused = true)]
async fn callers_that_are_parked_cost_the_last_no_more_than_their_turns() {
    for turn in [OFFER_TIME, Duration::from_millis(43)] {
        parked_turns(turn).await;
    }
}

#[tokio::test]
async fn h2_waiter_uses_checked_in_capacity() {
    let cfg = Config {
        max_connections_per_host: crate::ConnectionsPerHost::new(1).unwrap(),
        ..Config::default()
    };
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let Checkout::Dial(ticket) = pool
        .test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end)
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut waiter =
        std::pin::pin!(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end));
    assert!(poll_once(&mut waiter).await.is_none());
    let transport = Transport::origin(
        futures_lite::io::Cursor::new(Vec::new()),
        HttpProtocol::Http2,
    );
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
    let checkout =
        || Box::pin(pool.test_checkout(&a, HttpProtocol::Http1, Shared, &home, None, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let second = poll_once(checkout()).await.expect("waits for a dial");
    assert!(matches!(second, Ok(Checkout::Dial(_))));
    let transport = Transport::origin(
        futures_lite::io::Cursor::new(Vec::new()),
        HttpProtocol::Http2,
    );
    let held = first.connected(transport, &settings(&cfg), end.clock());
    let _held = held.unwrap();
    assert!(matches!(checkout().await, Ok(Checkout::Reused(_))));
}

/// No other request can use its connection, so nobody waits for the dial of
/// another or is told of its failure. The limits hold all the same.
#[tokio::test]
async fn h2_requests_dial_at_once_when_reuse_is_disabled() {
    let cfg = Config {
        max_connections_per_host: crate::ConnectionsPerHost::new(2).unwrap(),
        idle_pool: None,
        ..Config::default()
    };
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let a = key("a.test");
    let home = home();
    let end = deadline();
    let checkout =
        || Box::pin(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end));
    let Checkout::Dial(first) = checkout().await.unwrap() else {
        panic!()
    };
    let second = poll_once(checkout()).await;
    assert!(matches!(second, Some(Ok(Checkout::Dial(_)))));
    let transport = Transport::origin(
        futures_lite::io::Cursor::new(Vec::new()),
        HttpProtocol::Http2,
    );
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

/// Two callers after one eviction: the first gets the slot, and the other
/// learns at once that there is none.
#[tokio::test]
async fn a_slot_goes_to_the_caller_that_made_room_for_it() {
    // With room for one origin it is that which is evicted.
    for origins in [3, 1] {
        let mut cfg = Config::default();
        cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
        cfg.limits.origins = crate::OriginCount::new(origins).unwrap();
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let (a, b) = (key("a.test"), key("b.test"));
        let c = if origins == 1 { &b } else { &key("c.test") };
        let home = home();
        let end = deadline();
        let Checkout::Dial(ticket) = pool
            .test_checkout(&a, HttpProtocol::Http1, Shared, &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let transport = Transport::origin(
            futures_lite::io::Cursor::new(Vec::new()),
            HttpProtocol::Http1,
        );
        let connected = ticket.connected(transport, &settings(&cfg), end.clock());
        drop(connected.unwrap());
        let mut first = std::pin::pin!(granted(pool.test_checkout(
            &b,
            HttpProtocol::Http1,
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
                poll_once(pool.test_checkout(c, HttpProtocol::Http1, Shared, &home, None, &end))
                    .await;
            let refused = second.expect("a wait nothing can end").err();
            assert_eq!(
                refused.unwrap().kind(),
                ErrorKind::PoolFull(PoolLimit::Connections)
            );
        }
        assert!(matches!(first.await, Ok(Checkout::Dial(..))));
    }
}

async fn parked_turns(turn: Duration) {
    const PARKED: u32 = 25;
    let mut cfg = Config {
        idle_pool: Some(IdlePool {
            timeout: straumr_base::time::Timeout::Off,
            max_per_host: NonZeroUsize::new(1).unwrap(),
        }),
        ..Config::default()
    };
    cfg.limits.h2_streams(crate::StreamCount(1)).unwrap();
    let mut pool = Pool::new(&cfg, ClientPurpose::Application);
    Arc::get_mut(&mut pool).unwrap().turn = turn;
    let (a, home) = (key("a.test"), home());
    let end = Cutoff::after(Driver::Tokio.try_clock().unwrap(), Duration::from_secs(60));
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
        let io = tokio_util::compat::TokioAsyncReadCompatExt::compat(io);
        let transport = Transport::origin(io, HttpProtocol::Http2);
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
