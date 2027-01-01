use super::*;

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
        .block_on(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &here, None, &end))
        .unwrap();
    two.block_on(async {
        let there = home();
        let end = deadline();
        let other =
            poll_once(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &there, None, &end))
                .await;
        assert!(matches!(other, Some(Ok(Checkout::Dial(_)))));
    });
    drop(first);
}

/// A connection stays with the runtime that runs it, and gives way there
/// like any other when its room is needed.
#[test]
fn a_connection_is_not_shared_between_runtimes() {
    let mut cfg = Config::default();
    cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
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
            .test_checkout(&a, HttpProtocol::Http1, Shared, &here, None, &end)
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
    });
    let mut other = std::pin::pin!(granted(pool.test_checkout(
        &a,
        HttpProtocol::Http1,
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
