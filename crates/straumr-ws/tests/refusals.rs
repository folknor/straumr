//! What becomes of a refusal on its way to the client. A system answers with a reset if
//! input is left when a socket is closed, or still comes after that, and then the client
//! may not get to read what was sent before. On Linux it does read it, so these tests ask
//! for the end of the stream behind it as well.

use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};
use straumr_test_host::Peer;
use straumr_test_wait::patience;
use straumr_ws::{
    AcceptPolicy, Error, RequestRefusal,
    blocking::{self, TimedSocket},
};

#[cfg(feature = "tls")]
use straumr_test_tls::{Loopback, unverified_loopback};

const TOO_LARGE: &[u8] = b"HTTP/1.1 431 ";
const FORBIDDEN: &[u8] = b"HTTP/1.1 403 ";

/// Oversized, policy-refused and HTTP-invalid openings, some with unread input.
fn requests() -> [(Vec<u8>, &'static [u8], RequestRefusal); 5] {
    let mut large = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ".to_vec();
    large.resize(20 * 1024, b'x');
    let mut foreign = b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\
        Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: http://b\r\n\r\n"
        .to_vec();
    foreign.resize(20 * 1024, 0);
    let limit = straumr_ws::ServerHandshake::from_head(&large).unwrap_err();
    assert!(matches!(limit, RequestRefusal::HeadTooLarge(_)));
    [
        (large, TOO_LARGE, limit),
        (
            foreign,
            FORBIDDEN,
            RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin),
        ),
        (
            b"GET / HTTP/2.0\r\nHost: a\r\n\r\n".to_vec(),
            b"HTTP/1.1 505 ",
            RequestRefusal::HttpHead(straumr_ws::HttpRule::UnsupportedVersion),
        ),
        (
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(),
            b"HTTP/1.1 505 ",
            RequestRefusal::HttpHead(straumr_ws::HttpRule::UnsupportedVersion),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n".to_vec(),
            b"HTTP/1.1 501 ",
            RequestRefusal::HttpHead(straumr_ws::HttpRule::UnsupportedTransferEncoding),
        ),
    ]
}

/// Everything until the end, which is no reset.
fn read_refusal(client: &mut Peer, status: &[u8]) {
    let mut answer = Vec::new();
    let ended = client.read_to_end(&mut answer);
    assert!(answer.starts_with(status), "{ended:?}");
    assert!(answer.ends_with(b"\r\n\r\n"), "{ended:?}");
    ended.expect("a reset behind the refusal");
}

#[test]
fn a_blocking_refusal_arrives_in_front_of_unread_input() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    for (request, status, refusal) in requests() {
        let mut client = Peer::connect(listener.local_addr().unwrap(), patience());
        client.write_all(&request).unwrap();
        // All of it is there before anybody reads.
        let stream = TimedSocket::new(listener.accept().unwrap().0).unwrap();
        // While there is this one, the client reads an end only after a shutdown.
        let _held = stream.get_ref().try_clone().unwrap();
        let server = thread::spawn(move || {
            let deadline = straumr_base::time::Cutoff::after(
                std::sync::Arc::clone(straumr_host::SystemClock::shared()),
                Duration::from_secs(60),
            );
            blocking::accept_until(
                stream,
                straumr_ws::ServerOpening::new(),
                &AcceptPolicy::new(),
                &deadline,
            )
            .map(drop)
        });
        read_refusal(&mut client, status);
        drop(client);
        let error = straumr_test_wait::joined("the server", patience(), server).unwrap_err();
        assert!(matches!(error, Error::Request(got) if got == refusal));
    }
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread")]
async fn an_async_refusal_arrives_in_front_of_unread_input() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    for (request, status, refusal) in requests() {
        let mut client = Peer::connect(listener.local_addr().unwrap(), patience());
        client.write_all(&request).unwrap();
        let stream = listener.accept().unwrap().0;
        stream.set_nonblocking(true).unwrap();
        let stream = tokio::net::TcpStream::from_std(stream).unwrap();
        let server = tokio::spawn(async move { straumr_ws::tokio::accept(stream).await.map(drop) });
        let client = tokio::task::spawn_blocking(move || read_refusal(&mut client, status));
        client.await.unwrap();
        let error = server.await.unwrap().unwrap_err();
        assert!(matches!(error, Error::Request(got) if got == refusal));
    }
}

/// The goodbye of TLS and the end of the socket below it, with records left in there.
#[cfg(feature = "tls")]
#[test]
fn a_refusal_over_tls_arrives_in_front_of_unread_input() {
    use straumr_tls::{TlsStream, tls::Connection};

    let Loopback {
        server,
        client: client_config,
    } = unverified_loopback();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    for (request, status, refusal) in requests() {
        let address = listener.local_addr().unwrap();
        let config = client_config.clone();
        let client = thread::spawn(move || {
            let socket = Peer::connect(address, patience()).into_timed();
            let mut tls = TlsStream::new(socket, Connection::client(&config).unwrap()).unwrap();
            tls.write_all(&request).unwrap();
            let mut answer = Vec::new();
            let ended = tls.read_to_end(&mut answer);
            assert!(answer.starts_with(status), "{ended:?}");
            // With a close_notify, or it would be an error.
            ended.unwrap();
            // The socket has the end as well, and no reset.
            assert_eq!(tls.get_mut().read(&mut [0]).unwrap(), 0);
        });
        let socket = Peer::accept(&listener, patience());
        let _held = socket.try_clone().unwrap();
        let stream = TlsStream::new(socket.into_timed(), Connection::server(&server)).unwrap();
        let error = blocking::accept(stream).unwrap_err();
        assert!(matches!(error, Error::Request(got) if got == refusal));
        straumr_test_wait::joined("the client", patience(), client);
    }
}

/// It can have the refusal, but keeps the connection. No limit on the opening changes that.
#[test]
fn a_client_that_never_closes_is_let_go() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = Peer::connect(listener.local_addr().unwrap(), patience());
    client.write_all(&requests()[0].0).unwrap();
    let stream = TimedSocket::new(listener.accept().unwrap().0).unwrap();
    let begun = Instant::now();
    let error = blocking::accept_until(
        stream,
        straumr_ws::ServerOpening::new(),
        &AcceptPolicy::new(),
        &straumr_base::time::Cutoff::after(
            std::sync::Arc::clone(straumr_host::SystemClock::shared()),
            straumr_base::time::Timeout::Off,
        ),
    )
    .unwrap_err();
    assert!(matches!(error, Error::Request(_)), "{error:?}");
    assert!(begun.elapsed() >= Duration::from_secs(1));
}

#[cfg(feature = "tokio")]
mod polled {
    use super::*;
    use std::{
        io,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
    };
    use straumr_ws::{Cutoff, tokio as ws};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

    fn within(limit: Duration) -> Cutoff {
        Cutoff::after(Arc::new(ws::TokioClock::try_current().unwrap()), limit)
    }

    /// The time for the opening can end in the goodbye, or together with it.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_never_closes_is_let_go() {
        for (given, takes) in [(60_000, 1000), (1000, 1000), (300, 300)] {
            let (near, mut far) = tokio::io::duplex(1 << 16);
            far.write_all(&requests()[0].0).await.unwrap();
            let begun = tokio::time::Instant::now();
            let deadline = within(Duration::from_millis(given));
            let result = ws::accept_until(
                near,
                straumr_ws::ServerOpening::new(),
                &AcceptPolicy::new(),
                &deadline,
            )
            .await;
            assert!(matches!(result, Err(Error::Request(_))));
            let took = begun.elapsed();
            let takes = Duration::from_millis(takes);
            assert!(took >= takes && took < takes * 2, "{took:?}");
            let mut answer = Vec::new();
            far.read_to_end(&mut answer).await.unwrap();
            assert!(answer.starts_with(TOO_LARGE));
        }
    }

    /// It always has more to read, in uneven pieces.
    #[derive(Default)]
    struct Endless {
        head: Vec<u8>,
        answered: bool,
        shut: bool,
        discarded: usize,
    }
    impl AsyncRead for &mut Endless {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = buf.remaining().min(3001);
            if self.answered {
                assert!(
                    self.shut,
                    "it is not the end of the output that comes first"
                );
                self.discarded += n;
                buf.put_slice(&vec![b'x'; n]);
            } else {
                let n = n.min(self.head.len());
                buf.put_slice(&self.head[..n]);
                self.head.drain(..n);
            }
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for &mut Endless {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.answered = true;
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shut = true;
            Poll::Ready(Ok(()))
        }
    }

    /// The paused clock stands still, so only the count of bytes can end this.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_never_stops_is_let_go() {
        let mut stream = Endless {
            head: requests()[0].0.clone(),
            ..Endless::default()
        };
        let begun = tokio::time::Instant::now();
        let result = ws::accept(&mut stream).await;
        assert!(matches!(result, Err(Error::Request(_))));
        assert_eq!(begun.elapsed(), Duration::ZERO);
        assert_eq!(stream.discarded, 1 << 20);
    }

    /// Its shutdown would send what it holds.
    struct Stuck(DuplexStream);
    impl AsyncRead for Stuck {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Stuck {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            panic!("a shutdown behind a refusal that did not go out")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_that_finds_no_room_is_no_timeout() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        far.write_all(&requests()[1].0).await.unwrap();
        let result = ws::accept(Stuck(near)).await;
        assert!(matches!(
            result,
            Err(Error::Request(RequestRefusal::Policy(
                straumr_ws::PolicyRefusal::Origin
            )))
        ));
    }
}
