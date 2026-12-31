//! Dialling, and the one socket type over both reactors.
use crate::Cutoff;
use futures_lite::{AsyncRead, AsyncWrite, FutureExt};
mod connect;
mod dns;
mod failure;
mod race;
pub use dns::{Addresses, DnsPool, Resolve, Resolver, known_addresses, known_host};
use race::{AddressAttempt, Attempt, Window, race};
pub use straumr_host::dns::LookupError;
#[cfg(unix)]
pub use straumr_host::dns::ResolverFailure;
mod options;
#[cfg(feature = "blocking")]
mod reactor;
pub(crate) mod tuning;
#[cfg(all(unix, feature = "blocking"))]
mod unix;
#[cfg(unix)]
pub(crate) use connect::{connect_unix, unix_address};
pub use failure::{
    Coverage, DialError, DialWait, DialWaitObserver, InvalidAddress, ResolutionError,
};
pub use options::{DialContext, DialOptions};
#[cfg(feature = "blocking")]
pub use reactor::{AsyncIoStream, SharedSocket};
use tuning::{ANSWERS, LIVE, STARTS};
pub use tuning::{
    DEFAULT_ATTEMPT_DELAY, DEFAULT_CONNECT_TIMEOUT, DEFAULT_LOOKUPS, DEFAULT_TCP_KEEPALIVE, LOADS,
};
#[cfg(all(unix, feature = "blocking"))]
pub use unix::AsyncIoUnixStream;

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use straumr_base::ids::ClientConnection;

/// Which reactor sockets belong to. There is no default: that would depend on the features
/// that other crates in the build enable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Driver {
    #[cfg(feature = "blocking")]
    Blocking,
    #[cfg(feature = "tokio")]
    Tokio,
}
#[non_exhaustive]
pub enum Socket {
    #[cfg(feature = "blocking")]
    AsyncIo(AsyncIoStream),
    #[cfg(feature = "tokio")]
    Tokio(tokio_util::compat::Compat<tokio::net::TcpStream>),
}
impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Socket(..)")
    }
}

macro_rules! each {
    ($socket:expr, $cx:expr, $s:ident => $do:expr) => {
        match $socket.get_mut() {
            #[cfg(feature = "blocking")]
            Socket::AsyncIo($s) => $do,
            #[cfg(feature = "tokio")]
            Socket::Tokio($s) => straumr_host::poll_stream($do, $cx),
        }
    };
}
impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, cx, s => Pin::new(s).poll_read(cx, buf))
    }
}
impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, cx, s => Pin::new(s).poll_write(cx, buf))
            .map_err(straumr_host::sockets::write_failed)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, cx, s => Pin::new(s).poll_flush(cx))
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, cx, s => Pin::new(s).poll_close(cx))
    }
}
impl Socket {
    /// Remove the socket from its reactor and return it in blocking mode.
    pub fn into_std(self) -> io::Result<std::net::TcpStream> {
        let socket = match self {
            #[cfg(feature = "blocking")]
            Self::AsyncIo(s) => s.into_std()?,
            #[cfg(feature = "tokio")]
            Self::Tokio(s) => s.into_inner().into_std()?,
        };
        socket.set_nonblocking(false)?;
        Ok(socket)
    }
}
