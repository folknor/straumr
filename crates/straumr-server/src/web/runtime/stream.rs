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
pub struct Stream(Box<dyn Io>, Option<Box<Output>>);

/// Only installed on handoff. The same erased stream can also sit under
/// HTTP, which has its own clocks for the socket and flow control.
struct Output {
    pace: crate::pace::Pace,
    alarm: straumr_time::Alarm,
    tcp: Option<socket2::Socket>,
    options: crate::TcpOptions,
}
impl Stream {
    /// One that is such a stream already stays what it is.
    pub(super) fn new<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(stream: S) -> Self {
        match Self(Box::new(stream), None).downcast::<Self>() {
            Ok(inner) => *inner,
            Err(outer) => outer,
        }
    }
    pub(super) fn taken(
        mut self,
        cfg: &crate::TransportConfig,
        tcp: Option<socket2::Socket>,
    ) -> Self {
        self.1 = Some(Box::new(Output {
            pace: crate::pace::Pace::new(cfg.write_timeout),
            alarm: straumr_time::Alarm::off(std::sync::Arc::clone(cfg.clocks.clock())),
            tcp,
            options: cfg.tcp,
        }));
        self
    }
    /// Set the wait per 16 KiB across writes, flush and shutdown. Starts
    /// with the transport setting. Expiry returns a retryable `TimedOut`.
    /// A pending write counts until polled to completion or timeout.
    pub fn try_set_write_timeout(&mut self, timeout: straumr_time::Timeout) -> io::Result<()> {
        let Some(output) = &mut self.1 else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        if let Some(socket) = &output.tcp {
            output.options.apply_write(socket, timeout)?;
        }
        output.pace.set_timeout(timeout);
        output.alarm.disarm();
        Ok(())
    }

    fn output<T>(
        &mut self,
        cx: &mut Context<'_>,
        op: impl FnOnce(Pin<&mut dyn Io>, &mut Context<'_>) -> Poll<io::Result<T>>,
        count: impl FnOnce(&T) -> usize,
    ) -> Poll<io::Result<T>> {
        let stream = Pin::new(&mut *self.0);
        let Some(output) = &mut self.1 else {
            return op(stream, cx);
        };
        let Output { pace, alarm, .. } = &mut **output;
        let now = alarm.reading();
        pace.watch(true, now);
        let end = pace.end();
        // Zero asks for a single look.
        if pace.timeout().is_zero() || !end.passed(now).unwrap_or(true) {
            match op(stream, cx) {
                Poll::Ready(done) => {
                    alarm.disarm();
                    if let Ok(value) = &done {
                        pace.moved(count(value));
                    }
                    pace.watch(false, alarm.reading());
                    return Poll::Ready(done);
                }
                Poll::Pending => std::task::ready!(alarm.poll_until(cx, end)),
            }
        }
        alarm.disarm();
        pace.renew();
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
    /// The stream itself, if it is an `S`, for what only that can do: a `TcpStream`, a
    /// `runtime::UnixStream` and not Tokio's, a `tls::AsyncStream`, or what the hook has
    /// returned. A raw stream cannot enforce the write budget. Turn it off
    /// with [`Self::try_set_write_timeout`] first. A finite timeout or a type
    /// mismatch gives the original stream back.
    #[expect(clippy::unreachable, reason = "the type is compared first")]
    pub fn downcast<S: 'static>(self) -> Result<Box<S>, Self> {
        let any: &dyn Any = &*self.0;
        if !any.is::<S>()
            || self
                .1
                .as_ref()
                .is_some_and(|output| output.pace.timeout() != straumr_time::Timeout::Off)
        {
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
        self.output(cx, |io, cx| io.poll_write(cx, data), |n| *n)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.output(cx, AsyncWrite::poll_flush, |()| 0)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.output(cx, AsyncWrite::poll_shutdown, |()| 0)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.output(cx, |io, cx| io.poll_write_vectored(cx, data), |n| *n)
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

#[cfg(test)]
#[tokio::test]
async fn a_tokio_takeover_counts_short_writes_and_vectored_writes_together() {
    use std::{task::Waker, time::Duration};
    use straumr_time::Timeout;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let clock = straumr_test_support::HandClock::new();
    let second = Duration::from_secs(1);
    let mut cfg = crate::TransportConfig::default();
    cfg.clocks.monotonic = Some(clock.handle());
    cfg.write_timeout = Timeout::After(10 * second);
    let (one, mut other) = tokio::io::duplex(1);
    let mut stream = Stream::new(one).taken(&cfg, None);
    let mut cx = Context::from_waker(Waker::noop());
    stream.write_all(b"a").await.unwrap();
    assert!(Pin::new(&mut stream).poll_write(&mut cx, b"b").is_pending());
    clock.advance(6 * second);
    assert_eq!(other.read_u8().await.unwrap(), b'a');
    stream.write_all(b"b").await.unwrap();
    clock.advance(100 * second);
    stream.flush().await.unwrap();
    let data = [IoSlice::new(b"c")];
    assert!(
        Pin::new(&mut stream)
            .poll_write_vectored(&mut cx, &data)
            .is_pending()
    );
    clock.advance(4 * second);
    let error = stream.write_vectored(&data).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    stream.try_set_write_timeout(Timeout::Off).unwrap();
    assert!(Pin::new(&mut stream).poll_write(&mut cx, b"c").is_pending());
    clock.advance(100 * second);
    assert_eq!(other.read_u8().await.unwrap(), b'b');
    stream.write_all(b"c").await.unwrap();
    assert_eq!(other.read_u8().await.unwrap(), b'c');
    stream
        .try_set_write_timeout(Timeout::After(Duration::ZERO))
        .unwrap();
    stream.write_all(b"d").await.unwrap();
    let error = stream.write_all(b"e").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
