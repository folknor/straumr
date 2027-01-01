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
            alarm: straumr_base::time::Alarm::off(std::sync::Arc::clone(cfg.clocks.clock())),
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
        Pin::new(&mut self.0).poll_read(cx, buf)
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
async fn a_tokio_takeover_counts_until_everything_has_left() {
    use std::{task::Waker, time::Duration};
    use straumr_base::time::Timeout;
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
    let data = [IoSlice::new(b"c")];
    let mut waits = |stream: &mut Stream| {
        let write = Pin::new(stream).poll_write_vectored(&mut cx, &data);
        assert!(write.is_pending());
    };
    waits(&mut stream);
    // Nobody has said that the byte before has left, so the wait for that counts as well.
    clock.advance(4 * second);
    let error = stream.write_vectored(&data).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);

    waits(&mut stream);
    clock.advance(6 * second);
    assert_eq!(other.read_u8().await.unwrap(), b'b');
    stream.write_all(b"b").await.unwrap();
    stream.flush().await.unwrap();
    clock.advance(100 * second);
    waits(&mut stream);
    clock.advance(6 * second);
    waits(&mut stream);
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

/// Each message finds room in time, and is flushed. That is what the system does with it, and
/// says nothing of the client, which is far behind.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[tokio::test]
async fn a_client_that_is_behind_gets_no_new_time_for_each_small_write() {
    use std::{task::Waker, time::Duration};
    use straumr_test_support::Connection;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let clock = straumr_test_support::HandClock::new();
    let second = Duration::from_secs(1);
    let mut cfg = crate::TransportConfig::default();
    cfg.clocks.monotonic = Some(clock.handle());
    cfg.write_timeout = straumr_base::time::Timeout::After(10 * second);
    let Connection { near, far, .. } = Connection::tcp();
    let [near, mut far] = [near, far].map(|socket| {
        socket.set_nonblocking(true).unwrap();
        TcpStream::from_std(socket).unwrap()
    });
    let mut stream = Stream::new(near).taken(&cfg, None);
    let mut cx = Context::from_waker(Waker::noop());
    // Until the next write has to wait.
    let mut fill = |stream: &mut Stream| {
        let mut sent = 0;
        while let Ok(n) = within(stream).unwrap().try_write(&[1; 1 << 12]) {
            sent += n;
        }
        assert!(Pin::new(stream).poll_write(&mut cx, &[1; 100]).is_pending());
        sent
    };
    stream.write_all(&[1; 100]).await.unwrap();
    let mut sent = 100 + fill(&mut stream);
    clock.advance(6 * second);
    // It takes some, until there is room for one more.
    while !endpoint_has_room(&stream) {
        sent -= far.read(&mut [0; 1 << 14]).await.unwrap();
    }
    stream.write_all(&[1; 100]).await.unwrap();
    stream.flush().await.unwrap();
    sent += 100;

    let Output { pace, .. } = &mut **stream.1.as_mut().unwrap();
    let spent = pace.from(clock.time());
    assert_eq!(
        spent,
        crate::time::Deadline::after(clock.time(), 4 * second)
    );
    pace.settle(|| has_left(&*stream.0, None));
    assert_eq!(pace.from(clock.time()), spent);
    // Then it takes everything.
    far.read_exact(&mut vec![0; sent]).await.unwrap();
    stream.write_all(&[1; 100]).await.unwrap();
    fill(&mut stream);
    clock.advance(9 * second);
    fill(&mut stream);
}
/// Over TLS it is the socket below that tells, for a reply as for a takeover.
#[cfg(all(test, feature = "tls", any(target_os = "linux", target_os = "android")))]
#[tokio::test]
async fn a_tls_client_that_has_taken_everything_has_the_time_anew() {
    use crate::tls::{Acceptor, AsyncStream, Identity};
    use std::{task::Waker, time::Duration};
    use straumr_pki::RootCertStore;
    use straumr_test_support::Connection;
    use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let clock = straumr_test_support::HandClock::new();
    let second = Duration::from_secs(1);
    let mut cfg = crate::TransportConfig::default();
    cfg.clocks.monotonic = Some(clock.handle());
    cfg.write_timeout = straumr_base::time::Timeout::After(10 * second);
    let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let Connection { near, far, .. } = Connection::tcp();
    let [near, far] = [near, far].map(|socket| {
        socket.set_nonblocking(true).unwrap();
        TcpStream::from_std(socket).unwrap()
    });
    let acceptor = Acceptor::new(identity).unwrap();
    let client = straumr_tls::tls::Connection::client(&client).unwrap();
    let opening = straumr_tls::TlsStream::new_async(far, client);
    let (near, far) = straumr_test_support::join_woken!(acceptor.accept_async(near), opening);
    // What it reads from here on is not looked into.
    let mut far = far.unwrap().into_inner();
    let mut stream = Stream::new(near.unwrap().0).taken(&cfg, None);
    let has_left = |stream: &Stream| {
        let inner: &dyn Any = &*stream.0;
        let tls: &AsyncStream = inner.downcast_ref().unwrap();
        let of_reply = Below::of(None).has_left(tls);
        assert_eq!(of_reply, has_left(inner, None));
        of_reply
    };
    let end = |stream: &mut Stream| stream.1.as_mut().unwrap().pace.from(clock.time());
    let after = |time| crate::time::Deadline::after(clock.time(), time);

    stream.write_all(&[1; 100]).await.unwrap();
    stream.flush().await.unwrap();
    while within(&stream).unwrap().try_write(&[1; 1 << 12]).is_ok() {}
    assert!(!has_left(&stream));
    let mut cx = Context::from_waker(Waker::noop());
    // TLS takes it, and then it waits there.
    let _taken = Pin::new(&mut stream).poll_write(&mut cx, &[1; 100]);
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    clock.advance(6 * second);
    let mut block = vec![0; 1 << 16];
    let takes = async {
        loop {
            assert!(far.read(&mut block).await.unwrap() > 0);
        }
    };
    tokio::select! {
        flushed = stream.flush() => flushed.unwrap(),
        () = takes => {}
    }
    assert_eq!(end(&mut stream), after(4 * second));
    while !has_left(&stream) {
        assert!(far.read(&mut block).await.unwrap() > 0);
    }
    clock.advance(100 * second);
    stream.write_all(&[1; 100]).await.unwrap();
    assert_eq!(end(&mut stream), after(10 * second));
}
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn endpoint_has_room(stream: &Stream) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let tcp = within(stream).unwrap();
    let mut fds = [PollFd::new(tcp, PollFlags::OUT)];
    poll(&mut fds, Some(&Timespec::default())).unwrap() != 0
}
