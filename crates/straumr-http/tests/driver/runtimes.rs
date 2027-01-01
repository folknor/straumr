use super::*;

/// The first runtime still exists, but nobody runs it, nor the connection it
/// has open. The request goes out on a new one. A response read elsewhere
/// keeps the clock of the runtime it came from.
#[cfg(feature = "tokio")]
#[test]
fn tokio_client_does_not_wait_for_a_runtime_that_stands_still() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let open: Vec<_> = (0..2)
            .map(|_| {
                let mut s = accept(&listener);
                head(&mut s);
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
                s
            })
            .collect();
        drop(open);
    });
    let runtimes = [(); 2].map(|()| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    });
    // The second runtime's time is far behind the first's.
    let long = Duration::from_secs(3600);
    runtimes[0].block_on(async {
        tokio::time::pause();
        tokio::time::advance(long).await;
        tokio::time::resume();
    });
    let client = Client::try_tokio(setup()).unwrap();
    let get = || Request::get(&url).build().unwrap();
    let ask = |runtime: &tokio::runtime::Runtime| runtime.block_on(client.send(get())).unwrap();
    let text = |runtime: &tokio::runtime::Runtime, response: Response| {
        assert_eq!(runtime.block_on(response.text()).unwrap(), "ok");
    };
    let [first, second] = &runtimes;
    let response = ask(first);
    text(first, response);
    let response = ask(second);
    // The head can arrive before the body. Drive the socket on its own
    // runtime while reading the response on the one an hour ahead.
    thread::scope(|scope| {
        let (done, wait) = async_channel::bounded::<()>(1);
        scope.spawn(move || {
            second.block_on(async {
                straumr_test_wait::woken_within(patience(), wait.recv())
                    .await
                    .expect("waiting for the other runtime to read the response")
                    .expect_err("the reader closes the channel");
            });
        });
        text(first, response);
        drop(done);
    });
    straumr_test_wait::joined("the peer", patience(), peer);
}
/// The request is polled elsewhere for a while, on a runtime that serves no
/// sockets. The connection is opened where the request began all the same.
#[cfg(feature = "tokio")]
#[test]
fn tokio_socket_belongs_to_the_runtime_of_its_connection() {
    use futures_lite::future::{poll_once, yield_now};
    struct Slow(std::net::SocketAddr);
    impl Resolver for Slow {
        fn resolve(&self, _: &str, _: u16) -> Resolve {
            let addr = self.0;
            Box::pin(async move {
                yield_now().await;
                Ok(vec![addr])
            })
        }
    }
    let (url, peer) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let port = Url::parse(&url).unwrap().port().unwrap();
    let home = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let other = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let client = Client::try_tokio(Config {
        dial: straumr_dial::DialOptions {
            resolver: Some(straumr_base::Shared::new(Arc::new(Slow(
                ([127, 0, 0, 1], port).into(),
            )))),
            ..Default::default()
        },
        ..setup()
    })
    .unwrap();
    let mut send = Box::pin(client.send(Request::get("http://o.test/").build().unwrap()));
    assert!(home.block_on(poll_once(&mut send)).is_none());
    // It resolves and dials here.
    assert!(other.block_on(poll_once(&mut send)).is_none());
    let page = home.block_on(async { send.await.unwrap().text().await });
    assert_eq!(page.unwrap(), "ok");
    straumr_test_wait::joined("the peer", patience(), peer);
}

#[cfg(feature = "tokio")]
#[test]
#[cfg(feature = "h2")]
fn driver_cancellation_releases_dial_and_task_loss_wakes_body() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let c = Client::try_tokio(Config {
        connector: straumr_base::Shared::new(std::sync::Arc::<Never>::clone(&never)),
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        max_connections_per_host: straumr_http::ConnectionsPerHost::new(1).unwrap(),
        ..setup()
    })
    .unwrap();
    runtime.block_on(async {
        for _ in 0..3 {
            assert!(
                futures_lite::future::poll_once(c.send(Request::get("http://a/").build().unwrap()))
                    .await
                    .is_none()
            );
        }
    });
    assert_eq!(never.0.load(Ordering::SeqCst), 3);
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na")
            .unwrap();
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    });
    let response = runtime
        .block_on(
            Client::try_tokio(setup())
                .unwrap()
                .send(Request::get(&url).build().unwrap()),
        )
        .unwrap();
    drop(runtime);
    assert_eq!(
        futures_lite::future::block_on(response.bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::Local(LocalKind::Task)
    );
    straumr_test_wait::joined("the peer", patience(), t);
}
