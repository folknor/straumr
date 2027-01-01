use super::*;
use crate::tokio::WebSocket;
use ::tokio::io::ReadBuf;
use std::task::ready;

/// Opens a connection to a `ws://` or `wss://` URL and returns it ready
/// to use, with the subprotocol the server selected. Call it in a runtime
/// with IO and time enabled, and use the connection in the same one.
/// Dropping the future gives up the attempt. If the connection was there by then, that tries
/// once to close it and does not wait: see [`Dialer::with_connector`].
///
/// `handshake` carries the subprotocols, headers, `Origin`, limits and
/// keepalive. It can be used again: every call sends a fresh nonce in
/// place of its own.
///
/// # Errors
///
/// [`DialFailure`].
///
/// # Examples
///
/// ```
/// use straumr_ws::{ClientHandshake, Dialer, Message, tokio as ws};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
/// # let addr = listener.local_addr()?;
/// # let server = tokio::spawn(async move {
/// #     let mut ws = ws::accept(listener.accept().await.unwrap().0).await.unwrap();
/// #     ws.send("hello").await.unwrap();
/// # });
/// let request = ClientHandshake::template().with_header("authorization", b"Bearer t0k3n")?;
/// let (mut ws, _) = ws::dial(&format!("ws://{addr}/ws"), &request, &Dialer::new()).await?;
/// assert_eq!(ws.recv().await.transpose()?, Some(Message::text("hello")));
/// # server.await?;
/// # Ok(())
/// # }
/// ```
pub async fn dial(
    url: &str,
    handshake: &crate::opening::client::ClientOptions,
    dialer: &Dialer,
) -> Result<
    (
        WebSocket<Stream>,
        Option<crate::opening::client::SelectedProtocol>,
    ),
    DialFailure,
> {
    let opened = dialer.open(url, handshake).await?;
    let clock = opened.clock;
    let stream = Stream {
        connected: opened.stream,
    };
    let ws = WebSocket::opened(stream, opened.driver, clock);
    Ok((ws, opened.protocol))
}

/// The stream of a connection made by [`dial`].
///
/// # Examples
///
/// ```
/// use straumr_ws::tokio::{Stream, WebSocket};
///
/// struct Push {
///     socket: WebSocket<Stream>,
/// }
/// ```
pub struct Stream {
    connected: Connected,
}

impl Stream {
    /// Whose TLS [`crate::Error::tls`] is about for this stream: the server's for
    /// `wss`, that of the proxy for `ws` through an `https` proxy. `None`
    /// without TLS, or if the connector did not say.
    #[must_use]
    pub fn tls_peer(&self) -> Option<TlsPeer> {
        self.connected.tls_peer
    }

    /// What the TLS handshake with the server settled: the version, the cipher
    /// suite, the group of the key exchange and more. `None` for `ws`, or if the
    /// connector did not say.
    #[must_use]
    pub fn handshake(&self) -> Option<HandshakeInfo> {
        self.connected.handshake
    }
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream").finish_non_exhaustive()
    }
}

impl ::tokio::io::AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = ready!(self.connected.read(cx, buf.initialize_unfilled()))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl ::tokio::io::AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.connected.write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.connected.flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.connected.close(cx)
    }
}

#[test]
fn the_tokio_stream_never_invites_retry_after_a_transport_timeout() {
    use ::tokio::io::{AsyncRead as _, AsyncWrite as _};
    use io::ErrorKind;
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for kind in [
        ErrorKind::TimedOut,
        ErrorKind::WouldBlock,
        ErrorKind::Interrupted,
    ] {
        let mut stream = Stream {
            connected: Connected {
                io: Box::new(Says(Some(kind))),
                tls_peer: None,
                handshake: None,
            },
        };
        let mut io = Pin::new(&mut stream);
        for result in [
            io.as_mut().poll_read(&mut cx, &mut ReadBuf::new(&mut [0])),
            io.as_mut().poll_write(&mut cx, b"x").map_ok(drop),
            io.as_mut().poll_flush(&mut cx),
            io.as_mut().poll_shutdown(&mut cx),
        ] {
            if kind == ErrorKind::Interrupted {
                assert!(result.is_pending());
            } else {
                assert!(
                    matches!(result, Poll::Ready(Err(e)) if e.kind() == ErrorKind::ConnectionAborted)
                );
            }
        }
    }
}

/// Both pumps see the same interrupted flush after disconnection. Only a
/// completed handshake excuses a flush that still has no answer.
#[cfg(test)]
#[::tokio::test(crate = "::tokio", start_paused = true)]
async fn close_after_disconnect_checks_the_buffered_stream() {
    use io::ErrorKind::{Interrupted, NotConnected, PermissionDenied};

    #[derive(Default)]
    struct Disconnected {
        closed: bool,
        interrupted: bool,
        /// It does not say that it was put off, and only wakes its task.
        silent: bool,
        failed: bool,
    }
    impl AsyncRead for Disconnected {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }
    }
    impl AsyncWrite for Disconnected {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            assert!(!self.closed);
            self.closed = true;
            Poll::Ready(Err(NotConnected.into()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.closed {
                return Poll::Ready(Ok(()));
            }
            if !self.interrupted {
                self.interrupted = true;
                if self.silent {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                return Poll::Ready(Err(Interrupted.into()));
            }
            if self.failed {
                return Poll::Ready(Err(PermissionDenied.into()));
            }
            Poll::Pending
        }
    }

    let close = &[0x88, 0x80, 0, 0, 0, 0][..];
    let violation = &[0x81, 0][..];
    for (input, failed, silent) in [
        (close, false, false),
        (close, true, false),
        (close, true, true),
        (violation, false, false),
    ] {
        let io = || Disconnected {
            failed,
            silent,
            ..Disconnected::default()
        };
        let connected = || Connected {
            io: Box::new(io()),
            tls_peer: None,
            handshake: None,
        };
        let stream = Stream {
            connected: connected(),
        };
        let mut polled =
            WebSocket::from_upgraded(stream, input, crate::engine::Connection::server()).unwrap();
        let clock = Arc::clone(straumr_host::SystemClock::shared());
        let mut stream = straumr_host::stream::Blocking::new(
            super::blocking::Dialled(connected()),
            straumr_host::BlockingClock::require(clock),
        );
        stream.set_write_timeout(Timeout::After(Duration::ZERO));
        let mut ws = crate::blocking::WebSocket::from_upgraded(
            stream,
            input,
            crate::engine::Connection::server(),
        );
        let start = ::tokio::time::Instant::now();
        if input == violation {
            for result in [ws.read(), polled.recv().await.unwrap()] {
                assert!(matches!(
                    result,
                    Err(crate::driver::Error::Protocol(
                        crate::engine::WsError::UnmaskedFrame
                    ))
                ));
            }
            // A zero write timeout on the blocking stream lets the caller
            // resume. The pollable stream waits until the close deadline.
            assert!(ws.shutdown().unwrap_err().is_timeout());
            assert_eq!(
                start.elapsed(),
                crate::engine::Keepalive::DEFAULT_CLOSE_TIMEOUT
            );
            continue;
        }
        let polled = polled.finish().await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        for result in [polled, ws.shutdown()] {
            if failed {
                assert!(
                    matches!(result, Err(crate::driver::Error::Io(e)) if e.kind() == PermissionDenied)
                );
            } else {
                result.unwrap();
            }
        }
    }
}
