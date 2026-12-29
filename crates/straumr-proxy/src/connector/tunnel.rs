//! The streams that a connector hands out.
use super::proxy_tls::Heard;
use crate::{
    FailedRoute, NetworkStream, RouteTaken,
    route::Way,
    tls::TlsStream,
    unclaimed::{Leave, last_words},
};
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    fmt, io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use straumr_time::TimedSocket;

pub(crate) enum Inner {
    Plain(NetworkStream),
    Tls(Box<TlsStream<Heard>>),
}
/// An open stream to a target, direct or through a proxy. It implements the
/// futures-io traits, and those of tokio with the `tokio` feature.
///
/// # The end
///
/// Close it when you have nothing more to send, also after a read has given the end, and do not
/// only drop it: `close` of futures-io, or `shutdown` of tokio. That sends what is still on its
/// way, and then an `https` proxy gets a `close_notify`, by which it knows that the end was
/// meant. What the other side still sends can be read after that.
///
/// A read through an `https` proxy gives the end as soon as the proxy has said goodbye. Before
/// TLS 1.3 it is owed an answer, which can still be on its way then. A tunnel that is dropped
/// there can cut it off.
pub struct Tunnel {
    pub(super) inner: Inner,
    pub(super) way: Way,
}
impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tunnel(..)")
    }
}
impl Inner {
    /// Whether TLS with the proxy is what its errors come from.
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }
}
/// TLS with the proxy sends its `close_notify`, for which RFC 8446 section 6.1 asks. Without
/// TLS there is nothing to say that the end of the connection does not.
impl Leave for Inner {
    fn leave(self) {
        let Self::Tls(tls) = self else { return };
        // This leaves the driver behind, whose close would wake the task that last waited for
        // the proxy. It fails after a failure in either direction, and while the transport has
        // still to take or flush something. That can be a part of a request with a password,
        // which nobody may send any more.
        let Ok((mut heard, mut session, _)) = tls.into_parts() else {
            return;
        };
        if session.close().is_err() {
            return;
        }
        // Nothing, if the proxy had its answer to a `close_notify` before.
        let goodbye = session.pop();
        if !goodbye.is_empty() {
            last_words(&mut heard.socket, &goodbye);
        }
    }
}
#[cfg(feature = "http-connector")]
impl Leave for Tunnel {
    fn leave(self) {
        self.inner.leave();
    }
}
impl Tunnel {
    #[cfg(feature = "http-connector")]
    pub(crate) fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
    #[cfg(feature = "http-connector")]
    pub(crate) fn way(&self) -> &Way {
        &self.way
    }
    /// The route it goes.
    pub fn route(&self) -> &RouteTaken {
        &self.way.route
    }
    /// The routes that had failed when that one opened, in the order in which they were
    /// tried. One that was silent for its part of the time is among them.
    pub fn earlier(&self) -> &[FailedRoute] {
        &self.way.others
    }
    /// Hand an idle stream to blocking code. One that a [`Network`](crate::Network) made of
    /// anything but a socket gives `ErrorKind::Unsupported`.
    pub fn into_blocking(self) -> io::Result<BlockingTunnel> {
        let way = self.way;
        let stream = match self.inner {
            Inner::Plain(socket) => Blocking::Tcp(TimedSocket::new(socket.into_std()?)?),
            Inner::Tls(tls) => {
                let (socket, conn, rest) = tls.into_parts()?;
                Blocking::Tls {
                    stream: Box::new(straumr_tls::TlsStream::new(
                        TimedSocket::new(socket.socket.into_std()?)?,
                        conn,
                    )?),
                    rest: io::Cursor::new(rest),
                }
            }
        };
        Ok(BlockingTunnel {
            stream,
            way: Box::new(way),
            end: End::Open,
        })
    }
}
impl AsyncRead for Inner {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for Inner {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_close(cx),
            Self::Tls(s) => Pin::new(s).poll_close(cx),
        }
    }
}
impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
}
#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = std::task::ready!(AsyncRead::poll_read(self, cx, buf.initialize_unfilled()))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}
#[cfg(feature = "tokio")]
impl tokio::io::AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_close(self, cx)
    }
}

enum Blocking {
    Tcp(TimedSocket),
    Tls {
        stream: Box<straumr_tls::TlsStream<TimedSocket>>,
        /// Tunnel bytes that were decrypted along with the proxy's reply.
        rest: io::Cursor<Vec<u8>>,
    },
}
/// A `Tunnel` for blocking code.
///
/// Its timeouts are off at first. They are those of a [`TimedSocket`]: one read or write
/// of the socket waits no longer, whatever signals come, says
/// [`WouldBlock`](io::ErrorKind::WouldBlock) then and can be made again. A connection that
/// the system has given up is `ConnectionAborted`.
///
/// # The end
///
/// Call [`close`](Self::close) when you have nothing more to send, also after a read has given
/// the end, and do not only drop it. An `https` proxy knows by that that the end was meant.
pub struct BlockingTunnel {
    stream: Blocking,
    /// Behind a pointer for [`Self::into_tcp`], which can give all of this back.
    way: Box<Way>,
    end: End,
}
/// Of what is sent. TLS keeps its own part of it.
enum End {
    Open,
    /// The socket has yet to be shut down.
    Begun,
    Closed,
    /// The socket could not be shut down.
    Failed(io::ErrorKind),
}
impl fmt::Debug for BlockingTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlockingTunnel(..)")
    }
}
impl BlockingTunnel {
    /// The route it goes.
    pub fn route(&self) -> &RouteTaken {
        &self.way.route
    }
    /// The routes that had failed when that one opened, in the order in which they were
    /// tried. One that was silent for its part of the time is among them.
    pub fn earlier(&self) -> &[FailedRoute] {
        &self.way.others
    }
    /// See [`TimedSocket::set_read_timeout`].
    // None means: no limit, as on the sockets of the standard library
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.timed().set_read_timeout(timeout);
    }
    /// See [`TimedSocket::set_write_timeout`].
    // None means: no limit, as on the sockets of the standard library
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.timed().set_write_timeout(timeout);
    }
    fn timed(&mut self) -> &mut TimedSocket {
        match &mut self.stream {
            Blocking::Tcp(s) => s,
            Blocking::Tls { stream, .. } => stream.get_mut(),
        }
    }
    /// The TCP socket below any TLS.
    pub fn socket(&self) -> &TimedSocket {
        match &self.stream {
            Blocking::Tcp(s) => s,
            Blocking::Tls { stream, .. } => stream.get_ref(),
        }
    }
    /// Ends what is sent. An `https` proxy gets the rest of it and a `close_notify` first, and
    /// then the write side of the socket is shut down. What the other side still sends can be
    /// read after that.
    ///
    /// After [`WouldBlock`](io::ErrorKind::WouldBlock) call it again, which goes on where it
    /// was. The write timeout is for one write of the socket, and this can take several. Any
    /// other failure is final. Nothing more can be written once this was called, whatever came
    /// of it. If it has succeeded, another call does nothing.
    pub fn close(&mut self) -> io::Result<()> {
        match &self.end {
            End::Closed => return Ok(()),
            End::Failed(kind) => return Err((*kind).into()),
            End::Open | End::Begun => self.end = End::Begun,
        }
        if let Blocking::Tls { stream, .. } = &mut self.stream {
            // It keeps its failure by itself.
            stream.close()?;
        }
        loop {
            match self.socket().shutdown(std::net::Shutdown::Write) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // The other side was first, and nothing is left to shut down.
                Err(e) if e.kind() == io::ErrorKind::NotConnected => break,
                Err(e) => {
                    self.end = End::Failed(e.kind());
                    return Err(e);
                }
            }
        }
        self.end = End::Closed;
        Ok(())
    }
    /// The plain socket, unless TLS to the proxy wraps it.
    pub fn into_tcp(self) -> std::result::Result<TimedSocket, Self> {
        match self.stream {
            Blocking::Tcp(s) => Ok(s),
            stream => Err(Self { stream, ..self }),
        }
    }
}

impl io::Read for BlockingTunnel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.stream {
            Blocking::Tcp(s) => s.read(buf),
            Blocking::Tls { stream, rest } => match rest.read(buf)? {
                0 => stream.read(buf),
                n => Ok(n),
            },
        }
    }
}
impl io::Write for BlockingTunnel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.stream {
            // Also if the socket could not be shut down.
            Blocking::Tcp(_) if !matches!(self.end, End::Open) => {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            Blocking::Tcp(s) => s.write(buf),
            Blocking::Tls { stream, .. } => stream.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.stream {
            Blocking::Tcp(s) => s.flush(),
            Blocking::Tls { stream, .. } => stream.flush(),
        }
    }
}

/// The goodbye goes behind all that was written, and is not cut off by the end of the socket. Over
/// TCP there can be room for it sooner.
#[cfg(test)]
#[test]
fn a_blocking_close_without_room_goes_on_later() {
    use io::{Read as _, Write as _};
    use straumr_test_support::{Connection, Peer, patience};
    use straumr_tls::tls::{
        ClientConfig, ClientPolicy, Connection as Session, ProtocolVersion, ServerConfig,
        ServerPolicy, Trust,
    };
    let versions = [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3];
    let cases = versions.map(|version| Connection::each().map(move |ends| (version, ends)));
    for (version, Connection { near, far, held }) in cases.into_iter().flatten() {
        let trust = Trust::dangerously_accept_invalid_certificates();
        let client = ClientConfig::builder(ClientPolicy::public(), trust);
        let client = client.server_name("localhost").build().unwrap();
        let identity = straumr_test_tls::ServerCertificate::loopback(&[]).identity();
        let policy = ServerPolicy::public().versions(&[version]);
        let server = ServerConfig::builder(policy, identity).build().unwrap();
        let (go, reads) = std::sync::mpsc::channel();
        let proxy = std::thread::spawn(move || {
            let far = Peer::new(far, patience());
            let mut session = TlsStream::new(far, Session::server(&server)).unwrap();
            reads.recv_timeout(patience()).unwrap();
            let mut heard = Vec::new();
            session.read_to_end(&mut heard).unwrap();
            assert!(session.connection().received_close_notify());
            // Not before the socket has ended too.
            assert_eq!(session.get_mut().read(&mut [0]).unwrap(), 0);
            heard
        });
        let near = TimedSocket::new(near).unwrap();
        let stream = TlsStream::new(near, Session::client(&client).unwrap()).unwrap();
        let mut tunnel = BlockingTunnel {
            stream: Blocking::Tls {
                stream: Box::new(stream),
                rest: io::Cursor::default(),
            },
            way: Box::new(Way {
                route: RouteTaken::Direct,
                #[cfg(feature = "http-connector")]
                place: super::report::place(
                    straumr_http::DialContext::new(Default::default()).connection(),
                    &[crate::Route::Direct],
                    0,
                ),
                others: std::sync::Arc::default(),
            }),
            end: End::Open,
        };
        tunnel.set_write_timeout(Some(Duration::ZERO));
        let mut sent = 0;
        let full = loop {
            match tunnel.write(&[7; 1 << 14]) {
                Ok(n) => sent += n,
                Err(error) => break error,
            }
        };
        assert_eq!(full.kind(), io::ErrorKind::WouldBlock);
        let mut closed = false;
        for _ in 0..2 {
            match tunnel.close() {
                Ok(()) => closed = true,
                Err(error) => assert!(!closed && error.kind() == io::ErrorKind::WouldBlock),
            }
            assert!(!(held && closed), "there is room");
            let late = tunnel.write(b"x").unwrap_err();
            assert_ne!(late.kind(), io::ErrorKind::WouldBlock);
        }
        go.send(()).unwrap();
        tunnel.set_write_timeout(Some(patience()));
        for _ in 0..2 {
            tunnel.close().unwrap();
        }
        assert!(tunnel.write(b"x").is_err());
        let heard = proxy.join().unwrap();
        assert!(heard.len() == sent && heard.iter().all(|byte| *byte == 7));
    }
}
