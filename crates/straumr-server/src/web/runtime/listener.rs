//! Socket selection and setup for the shared Tokio admission loop.
use super::{
    AcceptBackoff, Duration, Failed, Handshake, Instant, Peer, Ready, Stream, TcpListener,
    TcpStream, io,
};
#[cfg(unix)]
use super::{Local, UnixStream};
use crate::{ListenerTransport, ListensOn, Security};
use std::task::{Context, Poll};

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

pub(super) trait Listen {
    type Stream: Setup + Send + 'static;
    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<(Self::Stream, Peer)>>;
    /// What there is to tell of it, as this listener. It is opened with `security`, unless it
    /// knows better.
    fn listens_on(&self, listener: usize, security: Security) -> ListensOn;
}
impl Listen for TcpListener {
    type Stream = TcpStream;
    fn listens_on(&self, listener: usize, security: Security) -> ListensOn {
        let address = self.local_addr().ok();
        ListensOn {
            listener,
            transport: ListenerTransport::Tcp { address },
            security,
        }
    }
    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<(TcpStream, Peer)>> {
        self.poll_accept(cx).map_ok(|(s, p)| {
            // As the blocking listeners do.
            drop(crate::blocking::endpoint::no_linger(&s));
            (s, Peer::Tcp(p))
        })
    }
}
#[cfg(unix)]
impl Listen for tokio::net::UnixListener {
    /// So that no way from here serves the bare socket.
    type Stream = UnixStream;
    fn listens_on(&self, listener: usize, security: Security) -> ListensOn {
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

/// A member of a mixed listener group served by [`super::Server::serve`].
pub enum Listener {
    Tcp(TcpListener),
    #[cfg(feature = "tls")]
    Tls(TcpListener, crate::tls::Acceptor),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
    #[cfg(unix)]
    Local(Local),
}

pub(super) enum Accepted {
    Tcp(TcpStream),
    #[cfg(feature = "tls")]
    Tls(TcpStream, crate::tls::Acceptor),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl Listen for Listener {
    type Stream = Accepted;
    fn listens_on(&self, listener: usize, security: Security) -> ListensOn {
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
    fn setup(&self, tcp: crate::TcpOptions, write_timeout: Duration) -> io::Result<()> {
        match self {
            #[cfg(feature = "tls")]
            Self::Tcp(s) | Self::Tls(s, _) => s.setup(tcp, write_timeout),
            #[cfg(not(feature = "tls"))]
            Self::Tcp(s) => s.setup(tcp, write_timeout),
            #[cfg(unix)]
            Self::Unix(s) => s.setup(tcp, write_timeout),
        }
    }
}

impl Accepted {
    pub(super) async fn open(self, _handshake: Handshake) -> Result<Ready<Stream>, Failed> {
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

/// Poll in rotation. This task is the sole acceptor, so no socket can sit
/// outside the admission queue in a listener task or channel. Empty slots
/// keep the indices of retired listeners. `now` is the time of the system, which is what a
/// listener that has run out of something waits for.
pub(super) async fn next_accept<L: Listen>(
    listeners: &[Option<(L, AcceptBackoff)>],
    cursor: &mut usize,
    now: Instant,
) -> (usize, io::Result<(L::Stream, Peer)>) {
    std::future::poll_fn(|cx| {
        for _ in 0..listeners.len() {
            let index = *cursor;
            *cursor = (index + 1) % listeners.len();
            if let Some((listener, retry)) = &listeners[index]
                && retry.until(now).is_none()
                && let Poll::Ready(result) = listener.poll(cx)
            {
                return Poll::Ready((index, result));
            }
        }
        Poll::Pending
    })
    .await
}

pub(super) trait Setup {
    fn setup(&self, tcp: crate::TcpOptions, write_timeout: Duration) -> io::Result<()>;
}
impl Setup for TcpStream {
    fn setup(&self, tcp: crate::TcpOptions, write_timeout: Duration) -> io::Result<()> {
        tcp.apply(&socket2::SockRef::from(self), write_timeout)
    }
}
#[cfg(unix)]
impl Setup for UnixStream {
    fn setup(&self, _: crate::TcpOptions, _: Duration) -> io::Result<()> {
        Ok(())
    }
}
