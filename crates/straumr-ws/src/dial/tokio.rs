use super::*;
use crate::tokio::WebSocket;
use ::tokio::io::ReadBuf;
use std::task::ready;
use straumr_base::wakers::CallerWaker;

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
    handshake: &crate::ClientOptions,
    dialer: &Dialer,
) -> Result<(WebSocket<Stream>, Option<crate::SelectedProtocol>), DialFailure> {
    let opened = dialer.open(url, handshake).await?;
    let clock = opened.clock;
    let stream = Stream {
        connected: opened.stream,
    };
    let ws = WebSocket::from_upgraded_with_clock(stream, &[], opened.connection, clock);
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
        let read = Pin::new(&mut self.connected.io).poll_read(cx, buf.initialize_unfilled());
        let n = ready!(poll_stream(
            read.map(|r| straumr_base::Transfer::Read.count(buf.remaining(), r)),
            cx
        ))?;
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
        let written = Pin::new(&mut self.connected.io).poll_write(cx, buf);
        poll_stream(
            written.map(|r| straumr_base::Transfer::Write.count(buf.len(), r)),
            cx,
        )
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_stream(Pin::new(&mut self.connected.io).poll_flush(cx), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_stream(Pin::new(&mut self.connected.io).poll_close(cx), cx)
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
            // budget: fixed: one error kind in a box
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

/// Between the work of a future that can be dropped at any time and the task that polls it.
///
/// Whatever that work registers for a wake, at any depth, is the waker of this. A TLS driver
/// wakes who last waited for a read when it is closed, and with the last close of [`DialIo`]
/// that can come in the middle of the drop of the future. Its executor may hold a lock then. So
/// this is dropped before the work, and from then on there is nobody to wake.
#[derive(Default)]
pub(super) struct Relay(Arc<Slot>);

/// The task to wake. No waker is called, cloned or dropped with this locked.
#[derive(Default)]
struct Slot(crate::locks::DialingLock<Option<CallerWaker>>);

impl Relay {
    pub(super) fn poll<F: Future>(&self, cx: &Context<'_>, work: Pin<&mut F>) -> Poll<F::Output> {
        // Before the poll, since that can wake at once.
        let task = CallerWaker::new(cx.waker());
        let before = self.0.0.lock().replace(task);
        drop(before);
        let waker = Waker::from(Arc::clone(&self.0));
        work.poll(&mut Context::from_waker(&waker))
    }
}

/// Of the one handle and not of the slot, which lives as long as anybody has its waker.
impl Drop for Relay {
    fn drop(&mut self) {
        let task = self.0.0.lock().take();
        drop(task);
    }
}

impl std::task::Wake for Slot {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let task = self.0.lock().take();
        // The executor can run other I/O inline. Neither its report of a lost
        // write nor its panic belongs to the stream that woke this dial.
        straumr_time::apart(|| straumr_base::wakers::wake_all(task));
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
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.closed {
                return Poll::Ready(Ok(()));
            }
            if !self.interrupted {
                self.interrupted = true;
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
    for (input, failed) in [(close, false), (close, true), (violation, false)] {
        let io = || Disconnected {
            failed,
            ..Disconnected::default()
        };
        let stream = Stream {
            // budget: fixed: one scripted stream
            connected: Connected {
                io: Box::new(io()),
                tls_peer: None,
                handshake: None,
            },
        };
        let mut polled = WebSocket::from_upgraded(stream, input, Connection::server());
        let mut ws = crate::blocking::WebSocket::from_upgraded(
            super::blocking::stream(io()),
            input,
            Connection::server(),
        );
        let start = ::tokio::time::Instant::now();
        if input == violation {
            for result in [ws.read(), polled.recv().await.unwrap()] {
                assert!(matches!(
                    result,
                    Err(crate::Error::Protocol(crate::WsError::UnmaskedFrame))
                ));
            }
            // A zero write timeout on the blocking stream lets the caller
            // resume. The pollable stream waits until the close deadline.
            assert!(ws.shutdown().unwrap_err().is_timeout());
            assert_eq!(start.elapsed(), crate::Keepalive::DEFAULT_CLOSE_TIMEOUT);
            continue;
        }
        let polled = polled.finish().await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        for result in [polled, ws.shutdown()] {
            if failed {
                assert!(matches!(result, Err(crate::Error::Io(e)) if e.kind() == PermissionDenied));
            } else {
                result.unwrap();
            }
        }
    }
}
