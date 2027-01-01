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
) -> Result<(WebSocket<Stream>, Option<crate::opening::Subprotocol>), DialFailure> {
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

#[cfg(test)]
mod tests;
