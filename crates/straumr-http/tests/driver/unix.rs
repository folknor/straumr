use super::*;
use straumr_base::time::Timeout;

#[test]
fn a_fixed_unix_socket_cannot_be_bypassed_by_loopback_tcp() {
    let mut cfg = Config {
        connector: straumr_base::Shared::new(Arc::new(Unix::new("/daemon.sock").unwrap())),
        scheme_policy: SchemePolicy::HttpsOrLoopback,
        ..setup()
    };
    let error = cfg.validate().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Invalid);
    let setting = std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<InvalidSetting>()
        .unwrap();
    assert_eq!(setting.id(), ClientSetting::SchemePolicy);
    assert_eq!(setting.setting(), "scheme_policy");
    assert!(BlockingClient::try_new(cfg.clone()).is_err());
    for policy in [SchemePolicy::Any, SchemePolicy::HttpsOnly] {
        cfg.scheme_policy = policy;
        cfg.validate().unwrap();
    }
}

/// The request reaches the socket with the URL's host in `Host`, as kvakk's
/// calls to tailscaled's LocalAPI need, and a silent peer runs into the head
/// deadline exactly as over TCP.
#[cfg(unix)]
#[test]
fn unix_socket_carries_host_and_keeps_deadlines() {
    let scratch = straumr_test_base::Scratch::new("driver-unix");
    let path = scratch.path().join("s.sock");
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    // The client's time passes only once its request is here.
    let clock = HandClock::new();
    let hand = Arc::clone(&clock);
    let serve = thread::spawn(move || {
        let mut heads = Vec::new();
        for answer in [true, false] {
            let mut s = Peer::new(l.accept().unwrap().0, patience());
            heads.push(read_head(&mut s).to_ascii_lowercase());
            if answer {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .unwrap();
            } else {
                // Hold the connection open and say nothing.
                hand.advance(T);
                drop(s.read(&mut [0]));
            }
        }
        heads
    });
    let c = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(Unix::new(&path).unwrap())),
        clock: Some(straumr_base::Shared::new(clock)),
        ..setup()
    })
    .unwrap();
    let url = "http://local-tailscaled.sock/localapi/v0/status";
    let body = c
        .send(Request::get(url).build().unwrap())
        .and_then(BlockingResponse::bytes)
        .unwrap();
    assert_eq!(body, b"ok");
    let quiet = Request::get(url)
        .head_timeout(Timeout::After(T))
        .build()
        .unwrap();
    assert_eq!(
        c.send(quiet).err().map(|e| e.kind()),
        Some(ErrorKind::HeadTimeout)
    );
    drop(c);
    let heads = straumr_test_wait::joined("the server", patience(), serve);
    assert!(
        heads[0].starts_with("get /localapi/v0/status http/1.1\r\n"),
        "{}",
        heads[0]
    );
    assert!(
        heads[0].contains("\r\nhost: local-tailscaled.sock\r\n"),
        "{}",
        heads[0]
    );
    // A path with nobody listening fails to connect.
    std::fs::remove_file(&path).unwrap();
    let c = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(Unix::new(&path).unwrap())),
        ..setup()
    })
    .unwrap();
    let error = c.send(Request::get(url).build().unwrap()).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
    assert!(matches!(
        dialled(&error),
        socket::DialError::Unreachable(e) if e.kind() == io::ErrorKind::NotFound
    ));
}

/// A path that cannot be a socket's is a setting. It is said before anything is
/// asked, and not repeated.
#[cfg(unix)]
#[test]
fn an_unusable_unix_path_is_a_setting() {
    let base = std::path::Path::new("/var/run");
    let unix = Unix::new(base.join("hunter2")).unwrap();
    assert!(!format!("{unix:?}").contains("hunter2"));
    for (path, reason) in [
        ("", UnixPathError::EmptySocketPath),
        ("hunter2", UnixPathError::RelativeSocketPath),
        ("/hunter2\0", UnixPathError::SocketPathNul),
        (
            &format!("/{}", "hunter2".repeat(50)),
            UnixPathError::SocketPathTooLong,
        ),
    ] {
        let error = Unix::new(path).unwrap_err();
        assert!(!format!("{error:?}").contains("hunter2"));
        assert_eq!(error, reason);
    }
}

/// Linux refuses at once what does not fit in the queue of the listener. That is
/// no wait, and no failure of this side.
#[cfg(target_os = "linux")]
#[test]
fn a_full_unix_listener_is_not_waited_for() {
    use socket2::{Domain, SockAddr, Socket, Type};
    let scratch = straumr_test_base::Scratch::new("driver-unix-full");
    let path = scratch.path().join("s.sock");
    let address = SockAddr::unix(&path).unwrap();
    let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    listener.bind(&address).unwrap();
    listener.listen(0).unwrap();
    let mut held = Vec::new();
    loop {
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        socket.set_nonblocking(true).unwrap();
        let connected = socket.connect(&address);
        held.push(socket);
        if let Err(e) = connected {
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
            break;
        }
    }
    let config = || Config {
        connector: straumr_base::Shared::new(Arc::new(Unix::new(&path).unwrap())),
        ..setup()
    };
    let request = || Request::get("http://daemon/").build().unwrap();
    let full = |error: Error| {
        assert_eq!(error.kind(), ErrorKind::Connect);
        assert!(matches!(
            dialled(&error),
            socket::DialError::Unreachable(e) if e.kind() == io::ErrorKind::WouldBlock
        ));
    };
    full(
        BlockingClient::try_new(config())
            .unwrap()
            .send(request())
            .err()
            .unwrap(),
    );
    #[cfg(feature = "tokio")]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sent = async { Client::try_tokio(config()).unwrap().send(request()).await };
        full(runtime.block_on(sent).err().unwrap());
    }
}

#[cfg(all(unix, feature = "tokio"))]
#[test]
fn unix_socket_on_tokio() {
    let scratch = straumr_test_base::Scratch::new("driver-unix-tokio");
    let path = scratch.path().join("s.sock");
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let serve = thread::spawn(move || {
        let mut s = Peer::new(l.accept().unwrap().0, patience());
        let head = read_head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
        head.to_ascii_lowercase()
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let body = runtime.block_on(async {
        let c = Client::try_tokio(Config {
            connector: straumr_base::Shared::new(Arc::new(Unix::new(&path).unwrap())),
            ..setup()
        })
        .unwrap();
        let r = c
            .send(Request::get("http://daemon/v1").build().unwrap())
            .await?;
        r.bytes().await
    });
    assert_eq!(body.unwrap(), b"hello");
    assert!(
        straumr_test_wait::joined("the server", patience(), serve).contains("\r\nhost: daemon\r\n")
    );
}

/// Linux tells nobody who waits for room in a Unix socket that the peer has shut down reading.
/// The client finds out without any timeout, on both drivers.
#[cfg(target_os = "linux")]
#[test]
fn an_upload_ends_if_a_unix_server_reads_no_more() {
    use std::task::{Context, Poll};
    /// Never at its end, and tells how often it was asked.
    struct Endless(Arc<AtomicUsize>);
    impl futures_lite::AsyncRead for Endless {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(buf.len()))
        }
    }
    let drivers = if cfg!(feature = "tokio") { 2 } else { 1 };
    for on_tokio in [false, true].into_iter().take(drivers) {
        let scratch = straumr_test_base::Scratch::new("driver-unix-room");
        let path = scratch.path().join("s.sock");
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let reads = Arc::clone(&asked);
        let (done, end) = std::sync::mpsc::channel::<()>();
        let serve = thread::spawn(move || {
            let mut s = Peer::new(l.accept().unwrap().0, patience());
            s.read_exact(&mut [0; 4]).unwrap();
            // Nothing is asked of the body any more once the output has no room. A client
            // that is held up for as long looks the same, and then fails at once. The tests of
            // the two transports do not depend on that.
            let mut last = 0;
            straumr_test_wait::eventually("a full socket", || {
                // real-time: nothing tells that the client waits for room.
                thread::sleep(T);
                let now = reads.load(Ordering::Relaxed);
                now > 0 && std::mem::replace(&mut last, now) == now
            });
            s.shutdown(std::net::Shutdown::Read).unwrap();
            // The socket stays.
            assert!(end.recv().is_err());
        });
        let error = straumr_test_wait::watched(straumr_test_wait::patience(), move || {
            let config = Config {
                connector: straumr_base::Shared::new(Arc::new(Unix::new(&path).unwrap())),
                connect_timeout: Timeout::Off,
                head_timeout: Timeout::Off,
                idle_timeout: Timeout::Off,
                total_timeout: Timeout::Off,
                ..Config::default()
            };
            let request = Request::builder(Method::POST, "http://daemon/")
                .body(Body::stream(Endless(asked), None))
                .build()
                .unwrap();
            #[cfg(feature = "tokio")]
            if on_tokio {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let sent = async { Client::try_tokio(config).unwrap().send(request).await };
                return runtime.block_on(sent).err().unwrap();
            }
            assert!(!on_tokio);
            BlockingClient::try_new(config)
                .unwrap()
                .send(request)
                .err()
                .unwrap()
        });
        assert_eq!(error.kind(), ErrorKind::Transport, "{error:?}");
        let cause = std::error::Error::source(&error).unwrap();
        let cause = cause.downcast_ref::<io::Error>().unwrap();
        assert_eq!(cause.kind(), io::ErrorKind::BrokenPipe);
        drop(done);
        straumr_test_wait::joined("the server", patience(), serve);
    }
}

/// It says that it reads no more, and only later why. Most likely the write of the client has
/// failed by then. The tests of the pump have that order for certain.
#[cfg(unix)]
#[test]
fn a_refusal_that_comes_after_a_failed_write_is_the_answer() {
    let drivers = if cfg!(feature = "tokio") { 2 } else { 1 };
    for on_tokio in [false, true].into_iter().take(drivers) {
        let scratch = straumr_test_base::Scratch::new("driver-unix-late");
        let path = scratch.path().join("s.sock");
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let serve = thread::spawn(move || {
            let mut s = Peer::new(l.accept().unwrap().0, patience());
            s.read_exact(&mut [0; 4]).unwrap();
            s.shutdown(std::net::Shutdown::Read).unwrap();
            // real-time: nothing tells that the write of the client has failed.
            thread::sleep(T);
            s.write_all(b"HTTP/1.1 413 No\r\nContent-Length: 2\r\n\r\nno")
                .unwrap();
        });
        let (status, body) = straumr_test_wait::watched(patience(), move || {
            let config = Config {
                connector: straumr_base::Shared::new(Arc::new(Unix::new(&path).unwrap())),
                // Its time stands still, so a slow machine changes nothing.
                clock: Some(straumr_base::Shared::new(HandClock::new())),
                ..Config::default()
            };
            let request = Request::builder(Method::POST, "http://daemon/")
                .body(Body::bytes(vec![b'x'; 8 << 20]))
                .build()
                .unwrap();
            #[cfg(feature = "tokio")]
            if on_tokio {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                return runtime.block_on(async {
                    let answer = Client::try_tokio(config)
                        .unwrap()
                        .send(request)
                        .await
                        .unwrap();
                    (answer.status, answer.bytes().await.unwrap())
                });
            }
            assert!(!on_tokio);
            let answer = BlockingClient::try_new(config)
                .unwrap()
                .send(request)
                .unwrap();
            (answer.status, answer.bytes().unwrap())
        });
        assert_eq!(status, 413);
        assert_eq!(body, b"no");
        straumr_test_wait::joined("the server", patience(), serve);
    }
}
