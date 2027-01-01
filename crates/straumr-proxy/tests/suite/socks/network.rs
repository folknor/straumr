#![cfg(feature = "http-connector")]
use crate::network::*;

/// SOCKS 5 is told an address, which is looked up on this side and has the port that was
/// asked for. A network that knows only names cannot give one.
#[test]
fn a_local_socks_lookup_goes_through_the_network() {
    let make = |found: Found| {
        let heard = Heard::default();
        let log = Arc::clone(&heard);
        let fake = Fake::with(
            move |ask| {
                let origin = ask.target() == DialTarget::Origin;
                assert_eq!(
                    ask.purpose() == straumr_proxy::LookupPurpose::SocksDestination,
                    origin
                );
                assert_eq!(ask.host(), if origin { "o.test" } else { "s.test" });
                let found = if origin { found.clone() } else { Found::ByName };
                Looking::local(async { Ok(found) })
            },
            move |ask| {
                assert!(ask.addresses().is_none());
                let mut peer = Peer::new(&[5, 0]);
                peer.takes = 3;
                peer.heard = Arc::clone(&log);
                open(peer)
            },
        );
        (fake, heard)
    };
    let (fake, _) = make(Found::ByName);
    let c = through(&["socks5://s.test"], &fake);
    assert!(matches!(
        why(block_on(c.connect(&origin()))),
        Error::Dial {
            target: DialTarget::Origin,
            step: DialStep::Lookup,
            source,..} if matches!(source.error(),DialError::Local(_))
    ));
    assert!(fake.dialled().is_empty());

    // The greeting alone, as this peer hears no more.
    let wrong_port = Found::Endpoints(vec!["192.0.2.7:9".parse().unwrap()].try_into().unwrap());
    let (fake, heard) = make(wrong_port);
    let c = through(&["socks5://s.test"], &fake);
    let target = origin();
    let mut connect = Box::pin(c.connect(&target));
    assert!(block_on(poll_once(&mut connect)).is_none());
    assert_eq!(*heard.lock().unwrap(), [5, 1, 0]);
    drop(connect);

    // All of the exchange.
    let found = Found::Endpoints(vec!["192.0.2.7:9".parse().unwrap()].try_into().unwrap());
    let heard = Heard::default();
    let log = Arc::clone(&heard);
    let fake = Fake::with(
        move |ask| {
            let found = if ask.purpose() == straumr_proxy::LookupPurpose::SocksDestination {
                found.clone()
            } else {
                Found::ByName
            };
            Looking::local(async { Ok(found) })
        },
        move |_| open_socks(&log),
    );
    let c = through(&["socks5://s.test"], &fake);
    block_on(c.connect(&target)).unwrap();
    let request = [5, 1, 0, 1, 192, 0, 2, 7, 0, 25];
    assert_eq!(heard.lock().unwrap()[3..], request);
}
/// Answers each message of an open SOCKS 5 proxy.
fn open_socks(heard: &Heard) -> Dialling {
    socks_that_says(heard, 0)
}
/// The same with this code for the target.
fn socks_that_says(heard: &Heard, code: u8) -> Dialling {
    struct Socks(Heard, usize, u8);
    impl AsyncRead for Socks {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let all = [5, 0, 5, self.2, 0, 1, 0, 0, 0, 0, 0, 0];
            let ready = if self.0.lock().unwrap().len() > 3 {
                12
            } else {
                2
            };
            let n = buf.len().min(ready - self.1);
            buf[..n].copy_from_slice(&all[self.1..self.1 + n]);
            self.1 += n;
            Poll::Ready(Ok(n))
        }
    }
    impl AsyncWrite for Socks {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let stream = Socks(Arc::clone(heard), 0, code);
    Dialling::local(async { Ok(NetworkStream::new(stream)) })
}

/// A proxy is asked for the second address of an origin on a new connection. Somebody else
/// finds it down before that is there. It answers on it, which is news to all.
#[test]
fn an_answer_is_news_on_every_connection() {
    let there = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (count, open_now) = (AtomicUsize::new(0), Arc::clone(&there));
    let fake = Fake::with(
        |ask| {
            let addresses = ["192.0.2.7", "192.0.2.8"].map(|a| a.parse().unwrap());
            let found = match ask.purpose() == straumr_proxy::LookupPurpose::SocksDestination {
                true => Found::Addresses(addresses.to_vec()),
                false => Found::ByName,
            };
            Looking::local(async { Ok(found) })
        },
        move |ask| {
            if ask.host() == "b.test" {
                return open(Peer::new(OPEN));
            }
            let heard = Heard::default();
            match count.fetch_add(1, SeqCst) {
                // The host is unreachable.
                0 => socks_that_says(&heard, 4),
                1 => {
                    let there = Arc::clone(&open_now);
                    ask.clone()
                        .trying(straumr_dial::socket::Coverage::All, async move {
                            std::future::poll_fn(|_| match there.load(SeqCst) {
                                true => Poll::Ready(()),
                                false => Poll::Pending,
                            })
                            .await;
                            open_socks(&heard).await
                        })
                }
                2 => fails(DialError::Unreachable(
                    io::ErrorKind::ConnectionRefused.into(),
                )),
                _ => open_socks(&heard),
            }
        },
    );
    let c = through(&["socks5://a.test", "http://b.test"], &fake);
    let (target, other) = (origin(), Target::new("x", "192.0.2.9", 25).unwrap());
    let mut first = Box::pin(c.connect(&target));
    assert!(block_on(poll_once(&mut first)).is_none());
    assert_eq!(fake.dialled(), ["a.test:1080", "a.test:1080"]);
    block_on(c.connect(&other)).unwrap();
    assert_eq!(fake.dialled(), ["a.test:1080", "b.test:80"]);
    there.store(true, SeqCst);
    assert!(block_on(poll_once(&mut first)).unwrap().is_ok());
    block_on(c.connect(&other)).unwrap();
    assert_eq!(fake.dialled(), ["a.test:1080"]);
}

/// The proxy is asked for one address after the other, and what it said last is the error.
/// Silence after that takes nothing back.
#[test]
fn the_latest_refusal_of_a_socks_proxy_counts() {
    type Then = fn() -> Dialling;
    let silent: Then = || fails(DialError::Silent(io::ErrorKind::TimedOut.into()));
    let gone: Then = || {
        fails(DialError::Unreachable(
            io::ErrorKind::ConnectionRefused.into(),
        ))
    };
    for (codes, then, expected) in [
        (&[3, 5][..], None, 5),
        (&[3, 5], Some(silent), 5),
        (&[3, 5], Some(gone), 5),
        (&[3, 5, 4], Some(silent), 4),
        // It has said something else since, which ends it.
        (&[3, 5, 1], Some(silent), 1),
    ] {
        let count = AtomicUsize::new(0);
        let addresses = codes.len() + usize::from(then.is_some());
        let fake = Fake::with(
            move |ask| {
                let list = (1..=addresses).map(|n| format!("192.0.2.{n}").parse().unwrap());
                let found = match ask.purpose() == straumr_proxy::LookupPurpose::SocksDestination {
                    true => Found::Addresses(list.collect()),
                    false => Found::ByName,
                };
                Looking::local(async { Ok(found) })
            },
            move |_| match codes.get(count.fetch_add(1, SeqCst)) {
                Some(code) => socks_that_says(&Heard::default(), *code),
                None => then.unwrap()(),
            },
        );
        let c = through(&["socks5://a.test", "direct"], &fake);
        let error = why(block_on(c.connect(&origin())));
        assert!(
            matches!(&error, straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Socks(reply)) if reply.code() == expected),
            "{error:?}"
        );
        let tried = addresses - usize::from(expected == 1);
        assert_eq!(fake.dialled().len(), tried);
    }
}

/// The first dial lasts beyond its turn. While the next route is opening,
/// SOCKS refuses one address and the dial for the second is still pending.
#[test]
fn a_socks_refusal_survives_another_route_opening() {
    let clock = HandClock::new();
    let count = AtomicUsize::new(0);
    let fake = Fake::with(
        |ask| {
            let found = if ask.purpose() == straumr_proxy::LookupPurpose::SocksDestination {
                let list = ["192.0.2.7", "192.0.2.8"].map(|a| a.parse().unwrap());
                Found::Addresses(list.to_vec())
            } else {
                Found::ByName
            };
            Looking::local(async { Ok(found) })
        },
        move |ask| {
            let socks = ask.host() == "a.test";
            let retry = socks && count.fetch_add(1, SeqCst) > 0;
            ask.clone()
                .trying(straumr_dial::socket::Coverage::All, async move {
                    if retry {
                        return std::future::pending().await;
                    }
                    let delay = Duration::from_millis(if socks { 1001 } else { 2 });
                    let mut alarm = ask.cutoff().cap(delay).0.alarm();
                    std::future::poll_fn(|cx| alarm.poll(cx)).await;
                    if socks {
                        socks_that_says(&Heard::default(), 4).await
                    } else {
                        open(Peer::new(OPEN)).await
                    }
                })
        },
    );
    let routes = ["socks5://a.test", "http://b.test"];
    let routes = routes.map(|url| Route::Proxy(Proxy::parse(url).unwrap()));
    let connector =
        ProxyConnector::new_with_clock(Resolver::routes(routes.to_vec()), clock.handle())
            .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(2)))
            .with_network(Arc::<Fake>::clone(&fake) as Arc<dyn Network>);
    let target = origin();
    let mut connect = Box::pin(connector.connect(&target));
    assert!(block_on(poll_once(&mut connect)).is_none());
    clock.advance(Duration::from_secs(1));
    assert!(block_on(poll_once(&mut connect)).is_none());
    clock.advance(Duration::from_millis(1));
    assert!(block_on(poll_once(&mut connect)).is_none());
    clock.advance(Duration::from_millis(1));
    let tunnel = block_on(poll_once(&mut connect)).unwrap().unwrap();
    assert_eq!(fake.dialled(), ["a.test:1080", "b.test:80", "a.test:1080"]);
    let [first] = tunnel.earlier() else {
        panic!("{:?}", tunnel.earlier());
    };
    assert!(
        matches!(&first.error, straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Socks(reply)) if reply.code() == 4)
    );
}
