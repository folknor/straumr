use super::*;
use straumr_base::time::Timeout;

#[test]
fn driver_pool_expiry_and_unread_drop() {
    for unread in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let t = thread::spawn(move || {
            let mut s = accept(&l);
            head(&mut s);
            let n = if unread { 10 } else { 1 };
            write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\na").unwrap();
            assert_eq!(s.read(&mut [0]).unwrap(), 0);
            let mut s = accept(&l);
            head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb")
                .unwrap();
        });
        let clock = HandClock::new();
        let c = BlockingClient::try_new(Config {
            clock: Some(clock.handle()),
            idle_pool: Some(straumr_http::IdlePool {
                timeout: Timeout::After(straumr_http::NonZeroDuration::new(T).unwrap()),
                ..Config::default().idle_pool.unwrap()
            }),
            ..setup()
        })
        .unwrap();
        let r = c.send(Request::get(&url).build().unwrap()).unwrap();
        if unread {
            drop(r);
        } else {
            assert_eq!(r.text().unwrap(), "a");
            let expiry = clock.time() + T;
            until(
                "the pool idle timer",
                || waiting_for(&clock, expiry) > 0,
                || {},
            );
            clock.advance(T * 3);
        }
        assert_eq!(
            c.send(Request::get(&url).build().unwrap())
                .unwrap()
                .text()
                .unwrap(),
            "b"
        );
        straumr_test_wait::joined("the peer", patience(), t);
    }
}

/// With one connection allowed, a place freed late is a request refused.
#[test]
fn driver_reuses_the_only_connection_as_soon_as_a_response_ends() {
    const ROUNDS: usize = 500;
    let (url, t) = server(|mut s| {
        for _ in 0..ROUNDS {
            head(&mut s);
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            assert!(head(&mut s).starts_with("get / "));
            s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            assert!(head(&mut s).starts_with("get /b "));
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
                .unwrap();
        }
    });
    let c = BlockingClient::try_new(Config {
        max_connections_per_host: straumr_http::ConnectionsPerHost::new(1).unwrap(),
        redirects: Redirect::SameOrigin(std::num::NonZeroUsize::MIN),
        total_timeout: Timeout::After(Duration::from_secs(60)),
        ..setup()
    })
    .unwrap();
    for _ in 0..ROUNDS {
        drop(c.send(Request::get(&url).build().unwrap()).unwrap());
        let r = c.send(Request::get(&url).build().unwrap()).unwrap();
        assert_eq!(r.text().unwrap(), "a");
    }
    straumr_test_wait::joined("the peer", patience(), t);
}

/// After the short drain grace a stalled redirect must release its place.
/// That must not be refused because its own connection is still in the way.
#[test]
fn driver_an_abandoned_response_makes_room_for_the_next_request() {
    const ROUNDS: usize = 200;
    for (per_host, total) in [(1, 256), (64, 1)] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let t = thread::spawn(move || {
            let mut s = accept(&l);
            for _ in 0..ROUNDS {
                assert!(head(&mut s).starts_with("get / "));
                s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 9\r\n\r\na")
                    .unwrap();
                assert_eq!(s.read(&mut [0]).unwrap(), 0);
                s = accept(&l);
                assert!(head(&mut s).starts_with("get /b "));
                s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            }
        });
        let mut cfg = Config {
            max_connections_per_host: straumr_http::ConnectionsPerHost::new(per_host).unwrap(),
            redirects: Redirect::SameOrigin(std::num::NonZeroUsize::MIN),
            total_timeout: Timeout::After(Duration::from_secs(60)),
            ..setup()
        };
        cfg.limits.connections = straumr_http::ConnectionCount::new(total).unwrap();
        let c = BlockingClient::try_new(cfg).unwrap();
        for _ in 0..ROUNDS {
            let r = c.send(Request::get(&url).build().unwrap()).unwrap();
            assert_eq!(r.status, 204);
        }
        straumr_test_wait::joined("the peer", patience(), t);
    }
}

#[cfg(feature = "h2")]
#[test]
fn driver_an_abandoned_stream_makes_room_for_the_next_request() {
    // HTTP/2 keeps the connection, and the stream's place is free.
    let (url, t) = h2_peer(|s| {
        for round in 0..200 {
            if round > 0 {
                while read_frame(s).0 != 1 {}
            }
            // 303 with Location: / and a body to come, then 204.
            s.write_all(&frame(1, 4, round * 4 + 1, b"\x08\x03303\x6e\x01/"))
                .unwrap();
            while read_frame(s).0 != 1 {}
            s.write_all(&frame(1, 5, round * 4 + 3, b"\x89")).unwrap();
        }
        drop(io::copy(s, &mut io::sink()));
    });
    let mut cfg = Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        max_connections_per_host: straumr_http::ConnectionsPerHost::new(1).unwrap(),
        redirects: Redirect::SameOrigin(std::num::NonZeroUsize::MIN),
        total_timeout: Timeout::After(Duration::from_secs(60)),
        ..setup()
    };
    cfg.limits.h2_streams(straumr_http::StreamCount(1)).unwrap();
    let c = BlockingClient::try_new(cfg).unwrap();
    for _ in 0..200 {
        let r = c.send(Request::get(&url).build().unwrap()).unwrap();
        assert_eq!(r.status, 204);
    }
    drop(c);
    straumr_test_wait::joined("the peer", patience(), t);
}

/// A connection that has ended holds its slot until its socket is gone. A
/// request in that moment waits for the slot.
#[test]
fn driver_waits_for_the_slot_of_a_connection_that_is_closing() {
    use std::{
        pin::Pin,
        sync::{Mutex, mpsc},
        task::{Context, Poll},
    };
    /// Answers one request and ends. Its drop takes until it is let go.
    struct Closing {
        reply: &'static [u8],
        asked: bool,
        dropping: mpsc::Sender<()>,
        go: Arc<Mutex<mpsc::Receiver<()>>>,
        open: Arc<AtomicUsize>,
    }
    impl futures_lite::AsyncRead for Closing {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if !self.asked {
                return Poll::Pending;
            }
            Poll::Ready(self.reply.read(out))
        }
    }
    impl futures_lite::AsyncWrite for Closing {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.asked = true;
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl Drop for Closing {
        fn drop(&mut self) {
            if self.dropping.send(()).is_ok() {
                self.go.lock().unwrap().recv().unwrap_or_default();
            }
            self.open.fetch_sub(1, Ordering::SeqCst);
        }
    }
    struct Dial(
        mpsc::Sender<()>,
        Arc<Mutex<mpsc::Receiver<()>>>,
        Arc<AtomicUsize>,
    );
    impl Connector for Dial {
        fn connect(&self, _: Target) -> Connect<'_> {
            let before = self.2.fetch_add(1, Ordering::SeqCst);
            assert_eq!(before, 0, "two sockets with one connection allowed");
            let io = Closing {
                reply: b"HTTP/1.1 204 No Content\r\n\r\n",
                asked: false,
                dropping: self.0.clone(),
                go: Arc::clone(&self.1),
                open: Arc::clone(&self.2),
            };
            Box::pin(async { Ok(Transport::origin(io, HttpProtocol::Http1)) })
        }
    }
    let (dropping, closing) = mpsc::channel();
    let (go, wait) = mpsc::channel();
    let clock = HandClock::new();
    let mut cfg = Config {
        clock: Some(clock.handle()),
        connector: straumr_base::Shared::new(Arc::new(Dial(
            dropping,
            Arc::new(Mutex::new(wait)),
            Arc::default(),
        ))),
        ..setup()
    };
    cfg.limits.connections = straumr_http::ConnectionCount::new(1).unwrap();
    let c = BlockingClient::try_new(cfg).unwrap();
    let get = || Request::get("http://a.test/").build().unwrap();
    c.send(get()).unwrap();
    closing.recv().unwrap();
    thread::scope(|scope| {
        // Only the second checkout has this deadline. It must have
        // reached the gate before the first socket is allowed to close.
        let expiry = clock.time() + T;
        let next = scope.spawn(|| {
            let request = get().into_builder().timeout(T).build().unwrap();
            c.send(request).unwrap().status
        });
        until(
            "the next request to wait for a slot",
            || waiting_for(&clock, expiry) >= 2,
            || go.send(()).unwrap_or_default(),
        );
        go.send(()).unwrap();
        assert_eq!(next.join().unwrap(), 204);
    });
}

/// The body is far larger than what the pump reads ahead, so it goes on only
/// as the caller reads.
#[test]
fn driver_a_response_outlives_its_client() {
    const LEN: usize = 4 << 20;
    let (url, t) = server(|mut s| {
        head(&mut s);
        write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\n\r\n").unwrap();
        s.write_all(&vec![b'x'; LEN]).unwrap();
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    });
    let c = BlockingClient::try_new(setup()).unwrap();
    let r = c.send(Request::get(&url).build().unwrap()).unwrap();
    drop(c);
    assert_eq!(r.bytes().unwrap().len(), LEN);
    straumr_test_wait::joined("the peer", patience(), t);
}

/// Goes by the first part of the path.
#[derive(Clone, Default)]
struct ByPath {
    ways: [RouteId; 2],
    lookups: Arc<AtomicUsize>,
    changes: RouteChanges,
    /// Each goes the way of the other.
    crossed: Arc<AtomicBool>,
    down: Arc<AtomicBool>,
    /// The next lookup is overtaken by a change that comes once it has begun.
    overtaken: Arc<AtomicBool>,
}
impl Router for ByPath {
    fn route<'a>(&'a self, origin: RoutePath<'a>, _: &'a Cutoff) -> Routing<'a> {
        Box::pin(async move {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            let url = origin.url();
            let first = url.path_segments().unwrap().next();
            if self.overtaken.swap(false, Ordering::SeqCst) {
                self.changes.advance();
            }
            if self.down.load(Ordering::SeqCst) {
                return Err(ConnectError::new(ConnectReason::Proxy));
            }
            let way = match first {
                Some("a") => 0,
                Some("b") => 1,
                Some("stuck") => std::future::pending().await,
                _ => return Err(ConnectError::new(ConnectReason::Proxy)),
            };
            let way = way ^ usize::from(self.crossed.load(Ordering::SeqCst));
            Ok(Routed::new(self.ways[way].clone(), Arc::new(Tcp)))
        })
    }
}
impl Connector for ByPath {
    fn routes(&self, _: RouteOrigin<'_>) -> Option<RouteSource<'_>> {
        Some(RouteSource::by_path(self, &self.changes))
    }
    fn connect(&self, _: Target) -> Connect<'_> {
        unreachable!("the way is known")
    }
}

/// The connector is asked about each path once, and those with the same answer have their
/// connections in common. A question that fails costs nothing but its own request.
#[test]
fn driver_shares_connections_between_paths_that_go_the_same_way() {
    use straumr_test_host::Server;
    use straumr_test_tls::head_so_far;
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::<_>::clone(&connections);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::concurrent(listener, move |mut s| {
        let number = accepted.fetch_add(1, Ordering::SeqCst);
        while !head_so_far(&mut s).is_empty() {
            write!(s, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{number}").unwrap();
        }
    });
    let ways = ByPath::default();
    let config = Config {
        connector: straumr_base::Shared::new(Arc::new(ways.clone())),
        ..setup()
    };
    let client = BlockingClient::try_new(config.clone()).unwrap();
    let send_by = |client: &BlockingClient, path: &str| {
        let url = format!("http://{}/{path}", server.address());
        let sent = client.send(Request::get(&url).build().unwrap());
        sent.and_then(BlockingResponse::text)
    };
    let send = |path: &str| send_by(&client, path);
    // Which connection it is, and how often the connector was asked by then.
    for (path, connection, lookups) in [
        ("a/1", "0", 1),
        ("a/2", "0", 2),
        ("a/1?query", "0", 2),
        ("b/1", "1", 3),
        ("a/2", "0", 3),
        ("b/1", "1", 3),
    ] {
        assert_eq!(send(path).unwrap(), connection, "{path}");
        assert_eq!(ways.lookups.load(Ordering::SeqCst), lookups, "{path}");
    }
    let lost = send("nowhere").unwrap_err();
    assert_eq!(lost.kind(), ErrorKind::Proxy);
    assert!(lost.unprocessed());
    let hurried = BlockingClient::try_new(Config {
        connect_timeout: Timeout::After(NonZeroDuration::new(T).unwrap()),
        ..config
    })
    .unwrap();
    let late = send_by(&hurried, "stuck").unwrap_err();
    assert_eq!(late.kind(), ErrorKind::ConnectTimeout);
    assert_eq!(late.connect_stage(), Some(ConnectStage::Connector));
    assert_eq!(send("a/1").unwrap(), "0");

    // Nothing is asked before a change is told. The open connections stay for whoever goes their way.
    let lookups = || ways.lookups.load(Ordering::SeqCst);
    let before = lookups();
    ways.crossed.store(true, Ordering::SeqCst);
    assert_eq!(send("a/1").unwrap(), "0");
    assert_eq!(lookups(), before);
    ways.changes.advance();
    for (path, connection, more) in [
        ("a/1", "1", 1),
        ("b/1", "0", 2),
        ("a/1", "1", 2),
        ("b/1", "0", 2),
    ] {
        assert_eq!(send(path).unwrap(), connection, "{path}");
        assert_eq!(lookups(), before + more, "{path}");
    }
    // What was known before is no answer where the connector has none.
    ways.changes.advance();
    ways.down.store(true, Ordering::SeqCst);
    assert_eq!(send("a/1").unwrap_err().kind(), ErrorKind::Proxy);
    ways.down.store(false, Ordering::SeqCst);
    assert_eq!(send("a/1").unwrap(), "1");
    // An answer from before a change is for the one who asked.
    ways.overtaken.store(true, Ordering::SeqCst);
    let before = lookups();
    for more in [1, 2, 2] {
        assert_eq!(send("a/3").unwrap(), "1");
        assert_eq!(lookups(), before + more);
    }
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    drop(client);
}

#[test]
fn a_late_redirect_body_returns_the_only_connection_at_eof() {
    let clock = HandClock::new();
    let timer = Arc::clone(&clock);
    let (url, peer) = server(move |mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 3\r\n\r\na")
            .unwrap();
        // Hold back the tail until the caller is waiting for it.
        let grace = timer.time() + Duration::from_millis(10);
        until(
            "the redirect drain",
            || waiting_for(&timer, grace) > 0,
            || timer.advance(patience()),
        );
        s.write_all(b"bc").unwrap();
        assert!(head(&mut s).starts_with("get /next "));
        s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
    });
    let client = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        max_connections_per_host: ConnectionsPerHost::new(1).unwrap(),
        redirects: Redirect::SameOrigin(std::num::NonZeroUsize::MIN),
        ..setup()
    })
    .unwrap();
    assert_eq!(client.get(&url).send().unwrap().status, 204);
    straumr_test_wait::joined("the peer", patience(), peer);
}

#[test]
fn a_redirect_does_not_depend_on_a_body_that_cannot_be_reused() {
    for fields in [
        "Content-Length: 8193",
        "Content-Length: 3\r\nConnection: close",
        "Transfer-Encoding: chunked",
        "Content-Length: 3",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let peer = thread::spawn(move || {
            let mut first = accept(&listener);
            head(&mut first);
            write!(
                first,
                "HTTP/1.1 302 Found\r\nLocation: /next\r\n{fields}\r\n\r\n"
            )
            .unwrap();
            if fields == "Content-Length: 3" {
                first.shutdown(std::net::Shutdown::Write).unwrap();
            }
            assert_eq!(first.read(&mut [0]).unwrap(), 0);
            let mut second = accept(&listener);
            assert!(head(&mut second).starts_with("get /next "));
            second
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .unwrap();
        });
        // No grace can expire on this clock.
        let client = BlockingClient::try_new(Config {
            clock: Some(straumr_base::Shared::new(HandClock::new())),
            redirects: Redirect::SameOrigin(std::num::NonZeroUsize::MIN),
            ..setup()
        })
        .unwrap();
        assert_eq!(client.get(&url).send().unwrap().status, 204);
        straumr_test_wait::joined("the peer", patience(), peer);
    }
}

#[test]
fn a_blocking_dial_releases_the_only_slot_when_its_caller_times_out() {
    struct FirstStalls(AtomicUsize);
    impl Connector for FirstStalls {
        fn connect(&self, target: Target) -> Connect<'_> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                Box::pin(std::future::pending())
            } else {
                Tcp.connect(target)
            }
        }
    }
    let (url, peer) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
    });
    let connector = Arc::new(FirstStalls(AtomicUsize::new(0)));
    let clock = HandClock::new();
    let mut cfg = Config {
        clock: Some(clock.handle()),
        connector: straumr_base::Shared::new(Arc::<FirstStalls>::clone(&connector)),
        ..setup()
    };
    cfg.limits.connections = ConnectionCount::new(1).unwrap();
    let client = BlockingClient::try_new(cfg).unwrap();
    thread::scope(|scope| {
        let first = scope.spawn(|| client.get(&url).timeout(T).send().err().unwrap());
        until(
            "the blocking connector",
            || connector.0.load(Ordering::SeqCst) > 0,
            || clock.advance(patience()),
        );
        clock.advance(T);
        assert_eq!(first.join().unwrap().kind(), ErrorKind::TotalTimeout);
    });
    assert_eq!(client.get(&url).send().unwrap().status, 204);
    assert_eq!(connector.0.load(Ordering::SeqCst), 2);
    straumr_test_wait::joined("the peer", patience(), peer);
}
