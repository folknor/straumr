//! Socket selection and setup for the shared Tokio admission loop.
use super::{Door, Failed, Handshake, Peer, Ready, Stream, TcpListener, TcpStream, Tokio, io};
#[cfg(unix)]
use super::{Local, UnixStream};
use crate::{ListenerTransport, ListensOn, Security};
use std::task::{Context, Poll};
use std::time::Instant;

/// One listener or a group with the same transport and hooks. Pass a single
/// socket, an array or a vector to the server. All sockets share admission,
/// worker threads, connection IDs and shutdown.
pub struct Listeners<L>(pub(super) Vec<L>);
impl<L> From<L> for Listeners<L> {
    fn from(listener: L) -> Self {
        Self(vec![listener])
    }
}
impl<L> From<Vec<L>> for Listeners<L> {
    fn from(listeners: Vec<L>) -> Self {
        Self(listeners)
    }
}
impl<L, const N: usize> From<[L; N]> for Listeners<L> {
    fn from(listeners: [L; N]) -> Self {
        Self(listeners.into())
    }
}

pub(crate) trait Listen {
    #[cfg(unix)]
    fn retirement(&self) -> Option<async_channel::Receiver<()>> {
        None
    }

    type Stream: Setup + Send + 'static;
    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<(Self::Stream, Peer)>>;
    /// What there is to tell of it, as this listener. It is opened with `security`, unless it
    /// knows better.
    fn listens_on(&self, listener: crate::ListenerId, security: Security) -> ListensOn;
}
impl Listen for TcpListener {
    type Stream = TcpStream;
    fn listens_on(&self, listener: crate::ListenerId, security: Security) -> ListensOn {
        ListensOn {
            listener,
            transport: ListenerTransport::tcp(self.local_addr()),
            security,
        }
    }
    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<(TcpStream, Peer)>> {
        self.poll_accept(cx).map_ok(|(s, p)| (s, Peer::Tcp(p)))
    }
}
#[cfg(unix)]
impl Listen for tokio::net::UnixListener {
    /// So that no way from here serves the bare socket.
    type Stream = UnixStream;
    fn listens_on(&self, listener: crate::ListenerId, security: Security) -> ListensOn {
        ListensOn {
            listener,
            transport: ListenerTransport::Unix,
            security,
        }
    }
    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<(Self::Stream, Peer)>> {
        self.poll_accept(cx)
            .map_ok(|(s, _)| (UnixStream::from(s), Peer::Unix))
    }
}

/// A member of a mixed listener group served by [`Server::serve`](crate::web::runtime::Server::serve).
#[non_exhaustive]
pub enum Listener {
    Tcp(TcpListener),
    #[cfg(feature = "tls")]
    Tls(TcpListener, crate::tls::Acceptor),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
    #[cfg(unix)]
    Local(Local),
}

pub(crate) enum Accepted {
    Tcp(TcpStream),
    #[cfg(feature = "tls")]
    Tls(TcpStream, crate::tls::Acceptor),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl Listen for Listener {
    #[cfg(unix)]
    fn retirement(&self) -> Option<async_channel::Receiver<()>> {
        match self {
            Self::Local(local) => Some(local.retired.clone()),
            _ => None,
        }
    }

    type Stream = Accepted;
    fn listens_on(&self, listener: crate::ListenerId, security: Security) -> ListensOn {
        match self {
            Self::Tcp(l) => l.listens_on(listener, security),
            #[cfg(feature = "tls")]
            Self::Tls(l, _) => l.listens_on(listener, Security::Tls),
            #[cfg(unix)]
            Self::Unix(l) | Self::Local(Local { listener: l, .. }) => {
                l.listens_on(listener, security)
            }
        }
    }
    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<(Accepted, Peer)>> {
        match self {
            Self::Tcp(l) => l.poll(cx).map_ok(|(s, p)| (Accepted::Tcp(s), p)),
            #[cfg(feature = "tls")]
            Self::Tls(l, acceptor) => l
                .poll(cx)
                .map_ok(|(s, p)| (Accepted::Tls(s, acceptor.clone()), p)),
            #[cfg(unix)]
            Self::Unix(l) | Self::Local(Local { listener: l, .. }) => {
                l.poll(cx).map_ok(|(s, p)| (Accepted::Unix(s), p))
            }
        }
    }
}

impl Setup for Accepted {
    fn setup(
        &self,
        tcp: crate::TcpOptions,
        write_timeout: straumr_base::time::Timeout,
        hidden: bool,
    ) -> io::Result<Option<socket2::Socket>> {
        match self {
            #[cfg(feature = "tls")]
            Self::Tcp(s) | Self::Tls(s, _) => s.setup(tcp, write_timeout, hidden),
            #[cfg(not(feature = "tls"))]
            Self::Tcp(s) => s.setup(tcp, write_timeout, hidden),
            #[cfg(unix)]
            Self::Unix(s) => s.setup(tcp, write_timeout, hidden),
        }
    }
}

impl Accepted {
    pub async fn open(self, _handshake: Handshake) -> Result<Ready<Stream>, Failed> {
        let stream = match self {
            Self::Tcp(stream) => Stream::new(stream),
            #[cfg(feature = "tls")]
            Self::Tls(socket, acceptor) => {
                let ready = _handshake.open_tls(socket, acceptor).await?;
                return Ok(Ready {
                    stream: Stream::new(ready.stream),
                    tls: ready.tls,
                });
            }
            #[cfg(unix)]
            Self::Unix(stream) => Stream::new(stream),
        };
        Ok(Ready::from(stream))
    }
}

/// What the next of the listeners gives, by its index. This task is the sole acceptor, so no
/// socket can sit outside the admission queue in a listener task or channel. `now` is that of
/// the wait that this is a part of.
pub(super) async fn next_accept<L: Listen>(
    door: &Door<L, L::Stream, Tokio>,
    now: Instant,
) -> (crate::admission::Position, io::Result<(L::Stream, Peer)>) {
    std::future::poll_fn(|cx| {
        for (index, listener) in door.open(now) {
            if let Poll::Ready(result) = listener.poll(cx) {
                return Poll::Ready((index, result));
            }
        }
        Poll::Pending
    })
    .await
}

impl crate::admission::AcceptedSocket for Accepted {
    fn no_linger(&self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.no_linger(),
            #[cfg(feature = "tls")]
            Self::Tls(s, _) => s.no_linger(),
            #[cfg(unix)]
            Self::Unix(s) => s.no_linger(),
        }
    }
}
impl crate::admission::AcceptedSocket for TcpStream {
    fn no_linger(&self) -> io::Result<()> {
        straumr_host::sockets::no_linger(self)
    }
}
#[cfg(unix)]
impl crate::admission::AcceptedSocket for UnixStream {
    fn no_linger(&self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) trait Setup: crate::admission::AcceptedSocket {
    /// Set the options of the socket. If it is about to be `hidden` in a stream that nobody here
    /// can look into, a second descriptor of it comes back for the options that change later,
    /// where there are any.
    fn setup(
        &self,
        tcp: crate::TcpOptions,
        write_timeout: straumr_base::time::Timeout,
        hidden: bool,
    ) -> io::Result<Option<socket2::Socket>>;
}
impl Setup for TcpStream {
    fn setup(
        &self,
        tcp: crate::TcpOptions,
        write_timeout: straumr_base::time::Timeout,
        hidden: bool,
    ) -> io::Result<Option<socket2::Socket>> {
        let socket = socket2::SockRef::from(self);
        tcp.apply(&socket, write_timeout)?;
        if hidden && cfg!(any(target_os = "linux", target_os = "android")) {
            return socket.try_clone().map(Some);
        }
        Ok(None)
    }
}
#[cfg(unix)]
impl Setup for UnixStream {
    fn setup(
        &self,
        _: crate::TcpOptions,
        _: straumr_base::time::Timeout,
        _: bool,
    ) -> io::Result<Option<socket2::Socket>> {
        Ok(None)
    }
}
