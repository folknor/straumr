use super::*;
use futures_io::{AsyncRead, AsyncWrite};

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    calls!(
        Futures,
        poll_futures_read,
        poll_futures_write,
        poll_futures_flush,
        poll_futures_shutdown,
        poll_futures_request_key_update
    );
    /// Use the caller's reactor for descriptor waits. The handshake keeps
    /// listening to the peer while this future is pending. An error fails
    /// the signer. Timer-only retries still use the supplied clock.
    pub async fn new_futures_awaiting<F: Future<Output = io::Result<()>>>(
        io: S,
        conn: Connection,
        clock: &dyn Clock,
        mut wait: impl FnMut(Readiness) -> F,
    ) -> Result<Self, StreamError> {
        Self::handshake_with::<Futures, _>(io, conn, clock, |ready| {
            let waiting = wait(ready);
            async move {
                waiting
                    .await
                    .map_err(|e| crate::tls::SignerFailure::new(e).into())
            }
        })
        .await
        .map_err(StreamError)
    }

    /// `new_async` for a futures-io stream, such as
    /// one from async-io or smol. The result implements the futures-io
    /// traits, and the handshake behaves the same, a blocking verifier
    /// included.
    ///
    /// A single read may also contain application data and a fatal error after
    /// the last handshake message. In that case construction fails and drops
    /// the data. Only a successfully constructed stream can deliver buffered data.
    pub async fn new_futures(io: S, conn: Connection) -> Result<Self, StreamError> {
        Self::handshake::<Futures>(io, conn)
            .await
            .map_err(StreamError)
    }
    /// Like [`Self::new_futures`] with a supplied clock for signer retries.
    pub async fn new_futures_on(
        io: S,
        conn: Connection,
        clock: &dyn straumr_base::time::Clock,
    ) -> Result<Self, StreamError> {
        Self::handshake_on::<Futures>(io, conn, clock)
            .await
            .map_err(StreamError)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut taken = 0;
        ready!(self.get_mut().poll_plain::<Futures>(cx, |plain| {
            taken = out.len().min(plain.len());
            out[..taken].copy_from_slice(&plain[..taken]);
            taken
        }))?;
        Poll::Ready(Ok(taken))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_send::<Futures>(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_all::<Futures>(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .attempt_end::<Futures>(cx)
            .into_poll()
            .map(|result| result.and_then(straumr_host::stream::Delivery::reported))
    }
}
