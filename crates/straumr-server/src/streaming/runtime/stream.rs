//! An upgraded connection of the listeners, whatever it runs over.
use crate::blocking::endpoint;
use std::{
    any::Any,
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};
use straumr_base::Transfer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Where the TCP socket of a connection is, for the options that change while it is served.
/// Each connection has one descriptor, unless a hook has hidden the socket.
pub(super) enum Below<S> {
    /// There is none, or it belongs to the caller.
    Nothing,
    Within(fn(&S) -> Option<&TcpStream>),
    /// Another descriptor of it.
    Beside(socket2::Socket),
}
impl<S> Below<S> {
    pub(super) fn apply_write(
        &self,
        stream: &S,
        options: crate::TcpOptions,
        timeout: straumr_base::time::Timeout,
    ) -> io::Result<()> {
        match self {
            Self::Nothing => Ok(()),
            Self::Within(find) => match find(stream) {
                Some(tcp) => options.apply_write(&socket2::SockRef::from(tcp), timeout),
                None => Ok(()),
            },
            Self::Beside(socket) => options.apply_write(socket, timeout),
        }
    }
    /// Whether all that the stream has flushed has left for the peer, by what can be told.
    pub(super) fn has_left(&self, stream: &S) -> bool {
        match self {
            Self::Nothing => true,
            Self::Within(find) => find(stream).is_none_or(endpoint::has_left),
            Self::Beside(socket) => endpoint::has_left(socket),
        }
    }
    /// What there is besides the stream.
    pub(super) fn beside(self) -> Option<socket2::Socket> {
        match self {
            Self::Beside(socket) => Some(socket),
            Self::Nothing | Self::Within(_) => None,
        }
    }
}
impl<S: 'static> Below<S> {
    pub(super) fn of(beside: Option<socket2::Socket>) -> Self {
        beside.map_or(Self::Within(|stream| within(stream)), Self::Beside)
    }
}

/// The TCP socket in one of the streams that a listener makes by itself.
fn within(stream: &dyn Any) -> Option<&TcpStream> {
    if let Some(Stream(inner, _)) = stream.downcast_ref() {
        let inner: &dyn Any = &**inner;
        return within(inner);
    }
    #[cfg(feature = "tls")]
    if let Some(tls) = stream.downcast_ref::<crate::tls::AsyncStream>() {
        return Some(tls.get_ref());
    }
    stream.downcast_ref()
}

/// Whether a write to this stream goes to the system at once, without a flush.
fn direct(stream: &dyn Any) -> bool {
    #[cfg(unix)]
    if stream.is::<super::UnixStream>() {
        return true;
    }
    stream.is::<TcpStream>()
}
/// Whether all that this stream has flushed has left for the peer, by what can be told.
fn has_left(stream: &dyn Any, beside: Option<&socket2::Socket>) -> bool {
    #[cfg(unix)]
    if let Some(unix) = stream.downcast_ref::<super::UnixStream>() {
        return endpoint::has_left(unix);
    }
    match beside {
        Some(socket) => endpoint::has_left(socket),
        None => within(stream).is_none_or(endpoint::has_left),
    }
}

/// Whether a stream of this type keeps the socket below it to itself, if it has one. It has to
/// agree with [`within`].
pub(super) fn hides<S: 'static>() -> bool {
    use std::any::TypeId;
    let known = [
        TypeId::of::<TcpStream>(),
        TypeId::of::<Stream>(),
        #[cfg(feature = "tls")]
        TypeId::of::<crate::tls::AsyncStream>(),
        #[cfg(unix)]
        TypeId::of::<super::UnixStream>(),
    ];
    !known.contains(&TypeId::of::<S>())
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send + Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}

/// The connection that a [`Server`](crate::web::runtime::Server) gives to
/// [`Reply::takeover_tokio`](crate::web::Reply::takeover_tokio): over TCP, TLS or a Unix
/// socket, or what the hook of [`tcp_with`](crate::web::runtime::Server::tcp_with) has made of it.
///
/// End it with `AsyncWriteExt::shutdown`, or through its WebSocket. On one of the TLS
/// listeners that also answers a client that has said goodbye.
pub struct Stream(Box<dyn Io>, Option<Box<Output>>);

/// Only installed on handoff. The same erased stream can also sit under
/// HTTP, which has its own clocks for the socket and flow control.
struct Output {
    pace: crate::pace::Pace,
    alarm: straumr_base::time::Alarm,
    /// Nothing that was written waits in the stream itself.
    flushed: bool,
    /// Of a socket that a hook has hidden.
    beside: Option<socket2::Socket>,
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
        beside: Option<socket2::Socket>,
    ) -> Self {
        self.1 = Some(Box::new(Output {
            pace: crate::pace::Pace::new(cfg.write_timeout),
            alarm: straumr_base::time::Alarm::off(cfg.clocks.clock().clone()),
            flushed: true,
            beside,
            options: cfg.tcp,
        }));
        self
    }
    /// Set the wait per 16 KiB across writes, flush and shutdown. Starts
    /// with the transport setting. Expiry returns a retryable `TimedOut`.
    /// The wait begins anew for a client that has taken all that was written, which TLS and the
    /// stream of a hook say only once they are flushed.
    /// A pending write counts until polled to completion or timeout.
    pub fn try_set_write_timeout(
        &mut self,
        timeout: straumr_base::time::Timeout,
    ) -> io::Result<()> {
        let Some(output) = &mut self.1 else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        if let Some(socket) = &output.beside {
            output.options.apply_write(socket, timeout)?;
        } else {
            let inner: &dyn Any = &*self.0;
            if let Some(tcp) = within(inner) {
                let socket = socket2::SockRef::from(tcp);
                output.options.apply_write(&socket, timeout)?;
            }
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
        flushes: bool,
    ) -> Poll<io::Result<T>> {
        let Some(output) = &mut self.1 else {
            return op(Pin::new(&mut *self.0), cx);
        };
        let Output {
            pace,
            alarm,
            flushed,
            beside,
            ..
        } = &mut **output;
        let below: &dyn Any = &*self.0;
        let direct = direct(below);
        if *flushed || direct {
            pace.settle(|| has_left(below, beside.as_ref()));
        }
        *flushed = false;
        let stream = Pin::new(&mut *self.0);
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
                        *flushed = flushes;
                    }
                    pace.watch(false, alarm.reading());
                    return Poll::Ready(done.map_err(crate::time::socket_abort));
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
                .is_some_and(|output| output.pace.timeout() != straumr_base::time::Timeout::Off)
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
        let read = Pin::new(&mut self.0).poll_read(cx, buf);
        if self.1.is_some() {
            read.map_err(crate::time::socket_abort)
        } else {
            read
        }
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let write = |io: Pin<&mut dyn Io>, cx: &mut Context<'_>| {
            io.poll_write(cx, data)
                .map(|wrote| Transfer::Write.count(data.len(), wrote))
        };
        self.output(cx, write, |n| *n, false)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.output(cx, AsyncWrite::poll_flush, |()| 0, true)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.output(cx, AsyncWrite::poll_shutdown, |()| 0, true)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let write = |io: Pin<&mut dyn Io>, cx: &mut Context<'_>| {
            io.poll_write_vectored(cx, data).map(|wrote| {
                // The same bytes can be in it more than once.
                let lengths = data.iter().map(|part| part.len());
                Transfer::Write.count(lengths.fold(0, usize::saturating_add), wrote)
            })
        };
        self.output(cx, write, |n| *n, false)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

#[cfg(test)]
mod tests;
