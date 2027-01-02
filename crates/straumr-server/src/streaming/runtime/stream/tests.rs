use super::*;

#[tokio::test]
async fn a_stream_is_never_in_another() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    let (one, mut other) = tokio::io::duplex(8);
    let stream = Stream::new(Stream::new(one));
    let mut stream = stream.downcast::<tokio::net::TcpStream>().unwrap_err();
    stream.write_all(b"ab").await.unwrap();
    let mut stream = stream.downcast::<DuplexStream>().unwrap();
    stream.write_all(b"cd").await.unwrap();
    drop(stream);
    let mut all = Vec::new();
    other.read_to_end(&mut all).await.unwrap();
    assert_eq!(all, b"abcd");
}

#[tokio::test]
async fn a_tokio_takeover_counts_until_everything_has_left() {
    use std::{task::Waker, time::Duration};
    use straumr_base::time::Timeout;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let clock = straumr_test_support::HandClock::new();
    let second = Duration::from_secs(1);
    let mut cfg = crate::TransportConfig::default();
    cfg.clocks.monotonic = Some(clock.handle());
    cfg.write_timeout = Timeout::After(10 * second);
    let (one, mut other) = tokio::io::duplex(1);
    let mut stream = Stream::new(one).taken(&cfg, None);
    let mut cx = Context::from_waker(Waker::noop());
    stream.write_all(b"a").await.unwrap();
    assert!(Pin::new(&mut stream).poll_write(&mut cx, b"b").is_pending());
    clock.advance(6 * second);
    assert_eq!(other.read_u8().await.unwrap(), b'a');
    stream.write_all(b"b").await.unwrap();
    clock.advance(100 * second);
    let data = [IoSlice::new(b"c")];
    let mut waits = |stream: &mut Stream| {
        let write = Pin::new(stream).poll_write_vectored(&mut cx, &data);
        assert!(write.is_pending());
    };
    waits(&mut stream);
    // Nobody has said that the byte before has left, so the wait for that counts as well.
    clock.advance(4 * second);
    let error = stream.write_vectored(&data).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);

    waits(&mut stream);
    clock.advance(6 * second);
    assert_eq!(other.read_u8().await.unwrap(), b'b');
    stream.write_all(b"b").await.unwrap();
    stream.flush().await.unwrap();
    clock.advance(100 * second);
    waits(&mut stream);
    clock.advance(6 * second);
    waits(&mut stream);
    clock.advance(4 * second);
    let error = stream.write_vectored(&data).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    stream.try_set_write_timeout(Timeout::Off).unwrap();
    assert!(Pin::new(&mut stream).poll_write(&mut cx, b"c").is_pending());
    clock.advance(100 * second);
    assert_eq!(other.read_u8().await.unwrap(), b'b');
    stream.write_all(b"c").await.unwrap();
    assert_eq!(other.read_u8().await.unwrap(), b'c');
    stream
        .try_set_write_timeout(Timeout::After(Duration::ZERO))
        .unwrap();
    stream.write_all(b"d").await.unwrap();
    let error = stream.write_all(b"e").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

/// Each message finds room in time, and is flushed. That is what the system does with it, and
/// says nothing of the client, which is far behind.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn a_client_that_is_behind_gets_no_new_time_for_each_small_write() {
    use std::{task::Waker, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let clock = straumr_test_support::HandClock::new();
    let second = Duration::from_secs(1);
    let mut cfg = crate::TransportConfig::default();
    cfg.clocks.monotonic = Some(clock.handle());
    cfg.write_timeout = straumr_base::time::Timeout::After(10 * second);
    let (near, far) = straumr_test_host::Peer::tcp_backpressure();
    let far = far.into_timed().into_inner().unwrap();
    let [near, mut far] = [near, far].map(|socket| {
        socket.set_nonblocking(true).unwrap();
        TcpStream::from_std(socket).unwrap()
    });
    let mut stream = Stream::new(near).taken(&cfg, None);
    let mut cx = Context::from_waker(Waker::noop());
    // Until the next write has to wait.
    let mut fill = |stream: &mut Stream| {
        let mut sent = 0;
        while let Ok(n) = within(stream).unwrap().try_write(&[1; 1 << 12]) {
            sent += n;
        }
        assert!(Pin::new(stream).poll_write(&mut cx, &[1; 100]).is_pending());
        sent
    };
    stream.write_all(&[1; 100]).await.unwrap();
    let mut sent = 100 + fill(&mut stream);
    clock.advance(6 * second);
    // It takes some, until there is room for one more.
    while !endpoint_has_room(&stream) {
        sent -= far.read(&mut [0; 1 << 14]).await.unwrap();
    }
    stream.write_all(&[1; 100]).await.unwrap();
    stream.flush().await.unwrap();
    sent += 100;

    let Output { pace, .. } = &mut **stream.1.as_mut().unwrap();
    let spent = pace.from(clock.time());
    assert_eq!(
        spent,
        crate::time::Deadline::after(clock.time(), 4 * second)
    );
    pace.settle(|| has_left(&*stream.0, None));
    assert_eq!(pace.from(clock.time()), spent);
    // Then it takes everything.
    far.read_exact(&mut vec![0; sent]).await.unwrap();
    stream.write_all(&[1; 100]).await.unwrap();
    fill(&mut stream);
    clock.advance(9 * second);
    fill(&mut stream);
}

/// Over TLS it is the socket below that tells, for a reply as for a takeover.
#[cfg(all(feature = "tls", any(target_os = "linux", target_os = "android")))]
#[tokio::test]
async fn a_tls_client_that_has_taken_everything_has_the_time_anew() {
    use crate::tls::{Acceptor, AsyncStream, Identity};
    use std::{task::Waker, time::Duration};
    use straumr_pki::RootCertStore;
    use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let clock = straumr_test_support::HandClock::new();
    let second = Duration::from_secs(1);
    let mut cfg = crate::TransportConfig::default();
    cfg.clocks.monotonic = Some(clock.handle());
    cfg.write_timeout = straumr_base::time::Timeout::After(10 * second);
    let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let (near, far) = straumr_test_host::Peer::tcp_backpressure();
    let far = far.into_timed().into_inner().unwrap();
    let [near, far] = [near, far].map(|socket| {
        socket.set_nonblocking(true).unwrap();
        TcpStream::from_std(socket).unwrap()
    });
    let acceptor = Acceptor::new(identity).unwrap();
    let client = straumr_tls::tls::Connection::client(&client).unwrap();
    let opening = straumr_tls::TlsStream::new_async(far, client);
    let (near, far) = straumr_test_wait::join_woken!(acceptor.accept_async(near), opening);
    // What it reads from here on is not looked into.
    let mut far = far.unwrap().into_inner();
    let mut stream = Stream::new(near.unwrap().0).taken(&cfg, None);
    let has_left = |stream: &Stream| {
        let inner: &dyn Any = &*stream.0;
        let tls: &AsyncStream = inner.downcast_ref().unwrap();
        let of_reply = Below::of(None).has_left(tls);
        assert_eq!(of_reply, has_left(inner, None));
        of_reply
    };
    let end = |stream: &mut Stream| stream.1.as_mut().unwrap().pace.from(clock.time());
    let after = |time| crate::time::Deadline::after(clock.time(), time);

    stream.write_all(&[1; 100]).await.unwrap();
    stream.flush().await.unwrap();
    while within(&stream).unwrap().try_write(&[1; 1 << 12]).is_ok() {}
    assert!(!has_left(&stream));
    let mut cx = Context::from_waker(Waker::noop());
    // TLS takes it, and then it waits there.
    let _taken = Pin::new(&mut stream).poll_write(&mut cx, &[1; 100]);
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    clock.advance(6 * second);
    let mut block = vec![0; 1 << 16];
    let takes = async {
        loop {
            assert!(far.read(&mut block).await.unwrap() > 0);
        }
    };
    tokio::select! {
        flushed = stream.flush() => flushed.unwrap(),
        () = takes => {}
    }
    assert_eq!(end(&mut stream), after(4 * second));
    while !has_left(&stream) {
        assert!(far.read(&mut block).await.unwrap() > 0);
    }
    clock.advance(100 * second);
    stream.write_all(&[1; 100]).await.unwrap();
    assert_eq!(end(&mut stream), after(10 * second));
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn endpoint_has_room(stream: &Stream) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let tcp = within(stream).unwrap();
    let mut fds = [PollFd::new(tcp, PollFlags::OUT)];
    poll(&mut fds, Some(&Timespec::default())).unwrap() != 0
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn a_tokio_takeover_exposes_socket_aborts_on_every_operation() {
    use crate::tls::{Acceptor, Identity};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    struct Aborted(Option<io::Error>);
    impl Aborted {
        fn fail<T>(&mut self) -> Poll<io::Result<T>> {
            Poll::Ready(Err(self.0.take().expect("one transport operation")))
        }
    }
    impl AsyncRead for Aborted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.fail()
        }
    }
    impl AsyncWrite for Aborted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.fail()
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.fail()
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.fail()
        }
    }
    let acceptor = Acceptor::new(Identity::self_signed_loopback(&["localhost"]).unwrap()).unwrap();
    for tls in [false, true] {
        for operation in ["read", "write", "vectored", "flush", "shutdown"] {
            let mut failure = straumr_test_host::socket_abort();
            let code = failure.raw_os_error().unwrap();
            if tls {
                let Err(error) = acceptor.accept_async(Aborted(Some(failure))).await else {
                    panic!("no ClientHello")
                };
                assert!(straumr_tls::transport_error(&error).is_some());
                failure = error;
            }
            let mut stream =
                Stream::new(Aborted(Some(failure))).taken(&crate::TransportConfig::default(), None);
            let error = match operation {
                "read" => stream.read_u8().await.unwrap_err(),
                "write" => stream.write(b"x").await.unwrap_err(),
                "vectored" => stream
                    .write_vectored(&[IoSlice::new(b"x")])
                    .await
                    .unwrap_err(),
                "flush" => stream.flush().await.unwrap_err(),
                _ => stream.shutdown().await.unwrap_err(),
            };
            assert_eq!(
                error.raw_os_error(),
                Some(code),
                "{operation} tls={tls}: {error:?}"
            );
        }
    }
}
