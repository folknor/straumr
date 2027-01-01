use super::*;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    calls!(
        Tokio,
        poll_tokio_read,
        poll_tokio_write,
        poll_tokio_flush,
        poll_tokio_shutdown,
        poll_tokio_request_key_update
    );
    /// Use the caller's reactor for descriptor waits. The handshake keeps
    /// listening to the peer while this future is pending. An error fails
    /// the signer. Timer-only retries still use the supplied clock.
    pub async fn new_async_awaiting<F: Future<Output = io::Result<()>>>(
        io: S,
        conn: Connection,
        clock: &dyn Clock,
        mut wait: impl FnMut(Readiness) -> F,
    ) -> Result<Self, StreamError> {
        Self::handshake_with::<Tokio, _>(io, conn, clock, |ready| {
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

    /// Complete a client or server handshake over a tokio stream. The
    /// result implements tokio's `AsyncRead` and `AsyncWrite`. For
    /// STARTTLS, finish the cleartext exchange and flush it first.
    /// Apply the caller's deadline to the entire future.
    ///
    /// When the connection's verifier
    /// [blocks](crate::tls::Connection::verifier_blocks), as
    /// `SystemTrust` does on Windows and macOS, received handshake bytes are fed on
    /// another thread so the executor keeps running. Cancelling
    /// the future then ends the wait, not the check, which keeps the thread and the
    /// session until it returns. If the verifier panics
    /// there, the panic goes on in this future, as if it had run in place.
    ///
    /// Checks and signer waits share the threads that the [process](crate::VerifierStats) allows,
    /// and each is sure of some. A check refused at capacity gives
    /// [`Error::VerifierUnavailable`](crate::tls::Error::VerifierUnavailable) with a
    /// [`VerifierLimit`](crate::VerifierLimit) source. A signer wait refused at capacity,
    /// a thread start failure or a lost result gives [`Error::Worker`](crate::tls::Error::Worker).
    /// Threads are reused, so a verifier must restore any thread state it changes.
    ///
    /// A single read may also contain application data and a fatal error after
    /// the last handshake message. In that case construction fails and drops
    /// the data. Only a successfully constructed stream can deliver buffered data.
    pub async fn new_async(io: S, conn: Connection) -> Result<Self, StreamError> {
        Self::handshake::<Tokio>(io, conn)
            .await
            .map_err(StreamError)
    }
    /// Like [`Self::new_async`] with a supplied clock for signer retries.
    pub async fn new_async_on(
        io: S,
        conn: Connection,
        clock: &dyn straumr_base::time::Clock,
    ) -> Result<Self, StreamError> {
        Self::handshake_on::<Tokio>(io, conn, clock)
            .await
            .map_err(StreamError)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        self.get_mut().poll_plain::<Tokio>(cx, |plain| {
            let n = out.remaining().min(plain.len());
            out.put_slice(&plain[..n]);
            n
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_send::<Tokio>(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_all::<Tokio>(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .attempt_end::<Tokio>(cx)
            .into_poll()
            .map(|result| result.and_then(straumr_host::stream::Delivery::reported))
    }
}
