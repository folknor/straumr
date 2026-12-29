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
    handshake: &crate::ClientOptions,
    dialer: &Dialer,
) -> Result<(WebSocket<Stream>, Option<crate::SelectedProtocol>), DialFailure> {
    let opened = dialer.open(url, handshake).await?;
    let clock = opened.clock;
    let stream = Stream {
        io: opened.io,
        tls_peer: opened.tls_peer,
        handshake: opened.handshake,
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
    io: Box<dyn Duplex>,
    tls_peer: Option<TlsPeer>,
    handshake: Option<HandshakeInfo>,
}

impl Stream {
    /// Whose TLS [`Error::tls`] is about for this stream: the server's for
    /// `wss`, that of the proxy for `ws` through an `https` proxy. `None`
    /// without TLS, or if the connector did not say.
    #[must_use]
    pub fn tls_peer(&self) -> Option<TlsPeer> {
        self.tls_peer
    }

    /// What the TLS handshake with the server settled: the version, the cipher
    /// suite, the group of the key exchange and more. `None` for `ws`, or if the
    /// connector did not say.
    #[must_use]
    pub fn handshake(&self) -> Option<HandshakeInfo> {
        self.handshake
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
        let read = Pin::new(&mut self.io).poll_read(cx, buf.initialize_unfilled());
        let n = ready!(poll_stream(checked_count(read, buf.remaining()), cx))?;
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
        let written = Pin::new(&mut self.io).poll_write(cx, buf);
        poll_stream(checked_count(written, buf.len()), cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_stream(Pin::new(&mut self.io).poll_flush(cx), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_stream(Pin::new(&mut self.io).poll_close(cx), cx)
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
            io: Box::new(Says(Some(kind))),
            tls_peer: None,
            handshake: None,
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
