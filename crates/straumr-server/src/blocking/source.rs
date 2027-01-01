//! What the accept loop listens on, and what that gives it.
use super::endpoint::{Endpoint, WakeBy};
use crate::{ListenerTransport, ListensOn, Peer, Security};
use rustix::event::{PollFd, PollFlags};
#[cfg(feature = "tls")]
use std::net::TcpStream;
#[cfg(all(unix, feature = "web"))]
use std::os::unix::net::UnixListener;
use std::{io, net::TcpListener, sync::Arc};

/// A listener of a server with threads. TLS is a matter of this, and of the transport that it
/// makes of a connection. The sockets in between know nothing of it.
pub(crate) enum Source {
    Tcp(TcpListener),
    #[cfg(feature = "tls")]
    Tls(TcpListener, crate::tls::Acceptor),
    #[cfg(all(unix, feature = "web"))]
    Unix(UnixListener),
}

/// A connection that was just accepted, with what its transport begins with. The acceptor is the
/// live one: its identity is that of the time at which the handshake begins, however long the
/// connection has waited for a place.
pub(crate) enum Inbound {
    Plain(Endpoint),
    #[cfg(feature = "tls")]
    Tls(Arc<TcpStream>, crate::tls::Acceptor),
}
impl Inbound {
    pub fn endpoint(&self) -> Endpoint {
        match self {
            Self::Plain(endpoint) => endpoint.clone(),
            #[cfg(feature = "tls")]
            Self::Tls(socket, _) => Endpoint::Tcp(Arc::clone(socket)),
        }
    }
    /// How a reader of it is woken that is to end by itself.
    pub fn wake_by(&self) -> WakeBy {
        match self {
            Self::Plain(_) => WakeBy::Both,
            // A TLS reader must still be able to send close_notify. On Winsock
            // shutdown cannot wake a read, so rely on the steps of its wait.
            #[cfg(all(feature = "tls", not(windows)))]
            Self::Tls(..) => WakeBy::ReadSide,
            #[cfg(all(feature = "tls", windows))]
            Self::Tls(..) => WakeBy::Steps,
        }
    }
}
impl crate::admission::AcceptedSocket for Inbound {
    fn no_linger(&self) -> io::Result<()> {
        let socket = match self {
            Self::Plain(Endpoint::Tcp(socket)) => socket,
            #[cfg(all(unix, feature = "web"))]
            Self::Plain(Endpoint::Unix(_)) => return Ok(()),
            #[cfg(feature = "tls")]
            Self::Tls(socket, _) => socket,
        };
        straumr_host::socket::no_linger(&**socket)
    }
}

impl Source {
    pub(super) fn poll_fd(&self) -> PollFd<'_> {
        match self {
            Self::Tcp(listener) => PollFd::new(listener, PollFlags::IN),
            #[cfg(feature = "tls")]
            Self::Tls(listener, _) => PollFd::new(listener, PollFlags::IN),
            #[cfg(all(unix, feature = "web"))]
            Self::Unix(listener) => PollFd::new(listener, PollFlags::IN),
        }
    }

    pub(super) fn prepare(&self) -> io::Result<()> {
        match self {
            Self::Tcp(listener) => listener.set_nonblocking(true),
            #[cfg(feature = "tls")]
            Self::Tls(listener, _) => listener.set_nonblocking(true),
            #[cfg(all(unix, feature = "web"))]
            Self::Unix(listener) => listener.set_nonblocking(true),
        }
    }
    /// What there is to tell of it, as this listener.
    pub(super) fn listens_on(&self, listener: crate::ListenerId) -> ListensOn {
        let (transport, security) = match self {
            Self::Tcp(socket) => (ListenerTransport::tcp(socket.local_addr()), Security::Plain),
            #[cfg(feature = "tls")]
            Self::Tls(socket, _) => (ListenerTransport::tcp(socket.local_addr()), Security::Tls),
            #[cfg(all(unix, feature = "web"))]
            Self::Unix(_) => (ListenerTransport::Unix, Security::Plain),
        };
        ListensOn {
            listener,
            transport,
            security,
        }
    }
    pub(super) fn accept(&self) -> io::Result<(Inbound, Peer)> {
        match self {
            Self::Tcp(listener) => listener
                .accept()
                .map(|(s, peer)| (Inbound::Plain(Endpoint::Tcp(Arc::new(s))), Peer::Tcp(peer))),
            #[cfg(feature = "tls")]
            Self::Tls(listener, acceptor) => listener
                .accept()
                .map(|(s, peer)| (Inbound::Tls(Arc::new(s), acceptor.clone()), Peer::Tcp(peer))),
            #[cfg(all(unix, feature = "web"))]
            Self::Unix(listener) => listener
                .accept()
                .map(|(s, _)| (Inbound::Plain(Endpoint::Unix(Arc::new(s))), Peer::Unix)),
        }
    }
}
