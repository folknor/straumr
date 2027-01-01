use super::*;

#[test]
fn test_tcp_opening_deadline() {
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let stream = listener.accept().unwrap().0;
    let error = blocking::accept_until(
        TimedSocket::new(stream).unwrap(),
        straumr_ws::ServerOpening::new(),
        &straumr_ws::AcceptPolicy::new(),
        &cutoff(std::time::Duration::ZERO),
    )
    .err()
    .unwrap();
    assert!(error.is_timeout());
    assert_eq!(
        error.interruption(),
        Some(straumr_ws::Interruption {
            resume: straumr_ws::Resume::RestartOpening,
            cause: straumr_ws::InterruptionCause::Timeout
        })
    );
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn test_tokio_opening_deadline() {
    use std::time::Duration;
    use tokio::time::Instant;

    let (server, _client) = tokio::io::duplex(4096);
    let (start, limit) = (Instant::now(), Duration::from_secs(2));
    let error = straumr_ws::tokio::accept_until(
        server,
        straumr_ws::ServerOpening::new(),
        &straumr_ws::AcceptPolicy::new(),
        &within(limit),
    )
    .await
    .err()
    .unwrap();
    assert!(error.is_timeout());
    assert_eq!(
        error.interruption(),
        Some(straumr_ws::Interruption {
            resume: straumr_ws::Resume::RestartOpening,
            cause: straumr_ws::InterruptionCause::Timeout
        })
    );
    assert!(start.elapsed() >= limit);
}

/// The system gave up on the connection, with all of the time left.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_dead_stream_is_not_the_deadline_of_the_opening() {
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Whether writes work.
    struct Dead(bool);
    fn dead<T>() -> Poll<io::Result<T>> {
        Poll::Ready(Err(ErrorKind::TimedOut.into()))
    }
    impl AsyncRead for Dead {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            dead()
        }
    }
    impl AsyncWrite for Dead {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.0 {
                return Poll::Ready(Ok(bytes.len()));
            }
            dead()
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let deadline = within(Duration::from_secs(60));
    let handshake = sample_options();
    let mut errors = Vec::new();
    for writes in [false, true] {
        let stream = Dead(writes);
        let result = straumr_ws::tokio::connect_until(
            stream,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &deadline,
        );
        errors.extend(result.await.err());
    }
    let policy = straumr_ws::AcceptPolicy::new();
    let result = straumr_ws::tokio::accept_until(
        Dead(true),
        straumr_ws::ServerOpening::new(),
        &policy,
        &deadline,
    );
    errors.extend(result.await.err());
    assert_eq!(errors.len(), 3);
    for error in errors {
        assert!(!error.is_timeout(), "{error:?}");
        let Error::Io(error) = error else {
            panic!("{error:?}")
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
        let timeout = straumr_host::stream::ended_by(&error).unwrap();
        assert_eq!(timeout.kind(), ErrorKind::TimedOut);
    }
}

/// The other end is in the middle of its opening by then, most likely.
fn meanwhile() {
    // real-time: nothing tells that it waits at the socket. If not, a test shows less.
    std::thread::sleep(std::time::Duration::from_millis(50));
}

/// Only the deadline counts, also one that never comes, and what the socket had is back after it.
#[test]
fn an_opening_by_a_deadline_passes_over_the_timeouts() {
    use std::{
        net::{TcpListener, TcpStream},
        thread,
        time::Duration,
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = thread::spawn(move || {
        let stream = listener.accept().unwrap().0;
        meanwhile();
        blocking::accept(TimedSocket::new(stream).unwrap()).unwrap()
    });
    let mut client = TimedSocket::new(client).unwrap();
    client.set_read_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
    client.set_write_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
    let handshake = ClientHandshake::template();
    let (mut ws, _) = blocking::connect_until(
        client,
        straumr_ws::Destination::new("localhost", "/").unwrap(),
        &handshake,
        &cutoff(straumr_base::time::Timeout::Off),
    )
    .unwrap();
    assert!(ws.read().unwrap_err().is_timeout());
    assert_eq!(
        ws.get_ref().write_timeout(),
        straumr_base::time::Timeout::After(Duration::ZERO)
    );
    drop(straumr_test_support::joined(
        "the server",
        straumr_test_support::patience(),
        server,
    ));
}

/// The last instants of the clock, in both drivers. The opening is late, so
/// its wait is armed.
#[test]
fn test_opening_deadline_can_be_the_last_instant() {
    use std::{
        net::{TcpListener, TcpStream},
        thread,
        time::Duration,
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let huge = Duration::MAX - Duration::from_nanos(1);
    let last = cutoff(huge);
    let peer = thread::spawn(move || {
        for _ in 0..2 {
            let stream = TimedSocket::new(TcpStream::connect(addr).unwrap()).unwrap();
            meanwhile();
            blocking::connect(
                stream,
                straumr_ws::Destination::new("localhost", "/").unwrap(),
            )
            .unwrap();
        }
    });
    let policy = straumr_ws::AcceptPolicy::new();
    let stream = listener.accept().unwrap().0;
    blocking::accept_until(
        TimedSocket::new(stream).unwrap(),
        straumr_ws::ServerOpening::new(),
        &policy,
        &last,
    )
    .unwrap();
    let stream = listener.accept().unwrap().0;
    #[cfg(not(feature = "tokio"))]
    blocking::accept_until(
        TimedSocket::new(stream).unwrap(),
        straumr_ws::ServerOpening::new(),
        &policy,
        &last,
    )
    .unwrap();
    #[cfg(feature = "tokio")]
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            stream.set_nonblocking(true).unwrap();
            let stream = tokio::net::TcpStream::from_std(stream).unwrap();
            straumr_ws::tokio::accept_until(
                stream,
                straumr_ws::ServerOpening::new(),
                &policy,
                &within(huge),
            )
            .await
            .unwrap();
        });
    straumr_test_support::joined("the peer", straumr_test_support::patience(), peer);
}

/// A deadline days away is waited for in steps, without starting over.
#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn test_tokio_opening_survives_the_steps_of_its_wait() {
    let (server, mut client) = tokio::io::duplex(4096);
    let deadline = within(straumr_base::time::MAX_WAIT * 3);
    let request = b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let policy = straumr_ws::AcceptPolicy::new();
    let accept = straumr_ws::tokio::accept_until(
        server,
        straumr_ws::ServerOpening::new(),
        &policy,
        &deadline,
    );
    let send = async {
        use tokio::io::AsyncWriteExt;
        client.write_all(&request[..40]).await.unwrap();
        straumr_test_support::paused::pass(straumr_base::time::MAX_WAIT * 2).await;
        client.write_all(&request[40..]).await.unwrap();
        client
    };
    let (accepted, _client) = straumr_test_support::join_woken!(accept, send);
    accepted.unwrap();
    assert!(!deadline.expired());
}

#[test]
fn an_opening_by_a_deadline_leaves_the_options_of_the_socket_alone() {
    use std::{
        net::{TcpListener, TcpStream},
        time::Duration,
    };

    for accepting in [true, false] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        #[expect(clippy::disallowed_methods, reason = "the peer is held here")]
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap(); // held-peer
        let observer = stream.try_clone().unwrap();
        // Somebody else changes one while the opening waits.
        let changed = Some(Duration::from_secs(5));
        let peer = std::thread::spawn(move || {
            meanwhile();
            #[expect(clippy::disallowed_methods, reason = "this thread has both ends")]
            observer.set_read_timeout(changed).unwrap(); // held-peer
            let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
            peer.write_all(if accepting { request } else { REFUSAL })
                .unwrap();
            (observer, peer)
        });
        let deadline = cutoff(Duration::from_secs(60));
        if accepting {
            let error = blocking::accept_until(
                TimedSocket::new(stream).unwrap(),
                straumr_ws::ServerOpening::new(),
                &straumr_ws::AcceptPolicy::new(),
                &deadline,
            )
            .err()
            .unwrap();
            assert!(matches!(error, Error::Request(_)));
        } else {
            let handshake = sample_options();
            let error = blocking::connect_until(
                TimedSocket::new(stream).unwrap(),
                straumr_ws::Destination::new("localhost", "/").unwrap(),
                &handshake,
                &deadline,
            )
            .err()
            .unwrap();
            assert_refused(error);
        }
        let (observer, _peer) =
            straumr_test_support::joined("the peer", straumr_test_support::patience(), peer);
        assert_eq!(observer.read_timeout().unwrap(), changed);
        assert_eq!(
            observer.write_timeout().unwrap(),
            Some(Duration::from_secs(3))
        );
    }
}

/// The server says nothing. Whichever is first ends the wait, the deadline or the timeout of the
/// stream.
#[test]
fn an_opening_over_any_stream_has_the_deadline_and_the_timeouts() {
    use std::time::{Duration, Instant};
    let short = Duration::from_millis(50);
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let handshake = sample_options();
    for (timeout, deadline) in [(None, Some(short)), (Some(short), None)] {
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut stream = TimedSocket::new(stream).unwrap();
        stream.set_read_timeout(timeout.map_or(straumr_base::time::Timeout::Off, Into::into));
        let start = Instant::now();
        let deadline = cutoff(deadline.map_or(straumr_base::time::Timeout::Off, Into::into));
        let opened = blocking::connect_until(
            blocking::Untimed(stream),
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &deadline,
        );
        assert!(opened.unwrap_err().is_timeout());
        assert!(start.elapsed() >= short);
    }
}
