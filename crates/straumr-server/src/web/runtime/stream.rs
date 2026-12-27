//! An upgraded connection of the listeners, whatever it runs over.
use std::{
    any::Any,
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

trait Io: AsyncRead + AsyncWrite + Unpin + Send + Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}

/// The connection that a [`Server`](super::Server) gives to
/// [`Reply::takeover_tokio`](crate::web::Reply::takeover_tokio): over TCP, TLS or a Unix
/// socket, or what the hook of [`tcp_with`](super::Server::tcp_with) has made of it.
///
/// End it with `AsyncWriteExt::shutdown`, or through its WebSocket. On one of the TLS
/// listeners that also answers a client that has said goodbye.
pub struct Stream(Box<dyn Io>);
impl Stream {
    /// One that is such a stream already stays what it is.
    pub(super) fn new<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(stream: S) -> Self {
        match Self(Box::new(stream)).downcast::<Self>() {
            Ok(inner) => *inner,
            Err(outer) => outer,
        }
    }
    /// The stream itself, if it is an `S`, for what only that can do: a `TcpStream`, a
    /// `runtime::UnixStream` and not Tokio's, a `tls::AsyncStream`, or what the hook has
    /// returned. Any other comes back as it was.
    #[expect(clippy::unreachable, reason = "the type is compared first")]
    pub fn downcast<S: 'static>(self) -> Result<Box<S>, Self> {
        let any: &dyn Any = &*self.0;
        if !any.is::<S>() {
            return Err(self);
        }
        let any: Box<dyn Any> = self.0;
        any.downcast().map_err(|_| unreachable!("just seen"))
    }
}
impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream").finish_non_exhaustive()
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, data)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

#[cfg(test)]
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
