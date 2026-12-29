use super::*;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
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
    /// The process has limits on that. While 64 of these threads work for handshakes that
    /// were given up, or 1024 of them work at all, any handshake with such a verifier can fail
    /// with [`Error::VerifierUnavailable`](crate::tls::Error::VerifierUnavailable), whose
    /// source is a [`VerifierLimit`](crate::VerifierLimit). The threads are used again, so a
    /// verifier has to put back whatever it changes for its thread.
    ///
    /// A single read may also contain application data and a fatal error after
    /// the last handshake message. In that case construction fails and drops
    /// the data. Only a successfully constructed stream can deliver buffered data.
    pub async fn new_async(io: S, conn: Connection) -> io::Result<Self> {
        Self::handshake::<Tokio>(io, conn).await
    }
    /// Like [`Self::new_async`] with a supplied clock for signer retries.
    pub async fn new_async_on(
        io: S,
        conn: Connection,
        clock: &dyn straumr_time::Clock,
    ) -> io::Result<Self> {
        Self::handshake_on::<Tokio>(io, conn, clock).await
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
        self.get_mut().poll_end::<Tokio>(cx)
    }
}
