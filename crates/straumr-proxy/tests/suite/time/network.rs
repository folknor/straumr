#![cfg(feature = "http-connector")]
use crate::network::*;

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
    let looking: fn(Lookup) -> Looking = |ask| ask.asking(never());
    let queued: fn(Lookup) -> Looking = |ask| {
        Looking::local(async move {
            ask.asking(async { Ok(Found::ByName) }).await?;
            never().await
        })
    };
    use straumr_dial::socket::Coverage;
    let silent: Wait = |ask| ask.trying(Coverage::All, never());
    let local: Wait = |_| Dialling::local(never());
    let partial: Wait = |ask| ask.trying(Coverage::Partial, never());
    let began_late: Wait = |ask| {
        Dialling::local(async move {
            late(&ask).await;
            ask.trying(Coverage::All, never()).await
        })
    };
    let queued_before: Wait = |ask| {
        Dialling::local(async move {
            ask.trying(Coverage::All, open(Peer::new(OPEN))).await?;
            ask.trying(Coverage::Partial, never()).await
        })
    };
    let queued_after: Wait = |ask| {
        Dialling::local(async move {
            ask.clone()
                .trying(Coverage::All, open(Peer::new(OPEN)))
                .await?;
            never().await
        })
    };
    for (case, lookup, connect, next, down) in [
        ("looking", Some(looking), silent, true, false),
        ("queued", Some(queued), silent, false, false),
        ("silent", None, silent, true, true),
        ("local", None, local, false, false),
        ("partial", None, partial, true, false),
        ("began late", None, began_late, false, false),
        ("queued before", None, queued_before, true, false),
        ("queued after", None, queued_after, false, false),
    ] {
        let fake = Fake::with(
            move |ask| match lookup {
                Some(lookup) if ask.host() == "a.test" => lookup(ask),
                _ => Looking::local(async { Ok(Found::ByName) }),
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
            .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(10)))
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
                assert!(next && proxy.host() == "b.test", "{case}");
                assert!(matches!(tunnel.earlier()[0].error, Error::Timeout { .. }));
            }
            Err(e) => {
                assert!(!next, "{case}: {e:?}");
                assert!(
                    matches!(e.route_error().unwrap(), Error::Timeout { .. }),
                    "{case}"
                );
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
        let ticker = std::thread::spawn(move || {
            while waits.recv().is_ok() {
                while !hand.waiting(straumr_test_support::Wait::One(share)) {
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
            ask.clone()
                .trying(straumr_dial::socket::Coverage::All, async move {
                    asked.send(()).unwrap();
                    std::future::pending().await
                })
        });
        let routes = through(&["http://a.test", "http://b.test"], &fake);
        let c = BlockingClient::try_new(Config {
            connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(routes))),
            clock: Some(clock.handle()),
            connect_timeout: straumr_base::time::Timeout::After(
                straumr_http::NonZeroDuration::new(share * 2).unwrap(),
            ),
            ..Config::default()
        })
        .unwrap();
        for n in 0..=waits_for_it {
            let mut order = BOTH;
            if n == waits_for_it {
                order.reverse();
            }
            let error = c.send(get("http://o.test/")).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
            assert_eq!(fake.dialled(), order);
        }
        drop((c, fake));
        straumr_test_wait::joined("clock driver", straumr_test_wait::patience(), ticker);
    }
}

/// A network that says the time is up while there is some has failed in a way of its own.
#[test]
fn time_that_is_left_has_not_run_out() {
    let fake = Fake::new(|ask| {
        ask.trying(
            straumr_dial::socket::Coverage::All,
            fails(DialError::Expired(straumr_dial::socket::DialWait::Local)),
        )
    });
    let c = through(&["http://a.test", "http://b.test"], &fake);
    assert!(matches!(
        why(block_on(c.connect(&origin()))),
        Error::Dial {
            target: DialTarget::Proxy,
            step: DialStep::Connect,
            source,..} if matches!(source.error(),DialError::Local(_))
    ));
    assert_eq!(fake.dialled(), ["a.test:80"]);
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
        Dialling::local(async { Ok(NetworkStream::new(stream)) })
    });
    let clock = HandClock::new();
    let second = Duration::from_secs(1);
    let route = Route::Proxy(Proxy::parse("https://localhost").unwrap());
    let c = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
        .with_timeout(straumr_base::time::Timeout::After(second))
        .with_proxy_tls(straumr_test_proxy::identity(&[]).1)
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
