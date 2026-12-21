//! The sockets a listener hands out, whatever their address family.
use super::{Duration, Read, Shutdown, Stream, TcpStream, Write, io};
use crate::Peer;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::{net::TcpListener, sync::Arc};

/// The listener policy follows each accepted transport into the registry.
#[derive(Clone)]
pub(crate) enum Security {
    Plain,
    #[cfg(feature = "tls")]
    Tls(crate::tls::Acceptor),
}

impl Security {
    fn wake(&self, force: bool) -> Option<Shutdown> {
        if force {
            return Some(Shutdown::Both);
        }
        match self {
            Self::Plain => Some(Shutdown::Both),
            // A TLS reader must still be able to send close_notify. On Winsock
            // shutdown cannot wake a read, so rely on the timed head slices.
            #[cfg(feature = "tls")]
            Self::Tls(_) => (!cfg!(windows)).then_some(Shutdown::Read),
        }
    }
}

/// A connected socket. Clones share one descriptor.
#[derive(Clone)]
pub(crate) enum Endpoint {
    Tcp(Arc<TcpStream>, Security),
    #[cfg(unix)]
    Unix(Arc<UnixStream>),
}

macro_rules! each {
    ($endpoint:expr, $socket:ident => $result:expr) => {
        match $endpoint {
            Endpoint::Tcp(socket, _) => {
                let mut $socket: &TcpStream = socket;
                let _ = &mut $socket;
                $result
            }
            #[cfg(unix)]
            Endpoint::Unix(socket) => {
                let mut $socket: &UnixStream = socket;
                let _ = &mut $socket;
                $result
            }
        }
    };
}

impl Endpoint {
    pub fn security(&self) -> &Security {
        match self {
            Self::Tcp(_, security) => security,
            #[cfg(unix)]
            Self::Unix(_) => &Security::Plain,
        }
    }
    pub fn wake(&self, force: bool) {
        if let Some(how) = self.security().wake(force) {
            drop(self.shutdown(how));
        }
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        each!(self, s => s.set_nonblocking(on))
    }
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        each!(self, s => s.shutdown(how))
    }
    /// The descriptor, for Unix readiness and nonblocking reads.
    #[cfg(unix)]
    pub(crate) fn fd(&self) -> rustix::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd as _;
        match self {
            Self::Tcp(socket, _) => socket.as_fd(),
            Self::Unix(socket) => socket.as_fd(),
        }
    }
    #[cfg(feature = "web")]
    #[allow(
        dead_code,
        reason = "for the poll fallback, where epoll and kqueue are missing"
    )]
    pub(crate) fn poll_fd(&self) -> rustix::event::PollFd<'_> {
        let flags = rustix::event::PollFlags::IN;
        match self {
            Self::Tcp(socket, _) => rustix::event::PollFd::new(&**socket, flags),
            #[cfg(unix)]
            Self::Unix(socket) => rustix::event::PollFd::new(&**socket, flags),
        }
    }
    /// Read what is there without waiting. `None` if nothing is.
    pub(crate) fn try_read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        #[cfg(not(any(unix, windows)))]
        self.set_nonblocking(true)?;
        let result = loop {
            #[cfg(unix)]
            let received = recv_now(self.fd(), buf);
            #[cfg(windows)]
            let received = match self {
                Self::Tcp(socket, _) => recv_now(socket, buf),
            };
            #[cfg(not(any(unix, windows)))]
            let received = (&mut &*self).read(buf);
            match received {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                result => break result,
            }
        };
        #[cfg(not(any(unix, windows)))]
        self.set_nonblocking(false)?;
        match result {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub(super) fn setup(&self, tcp: crate::TcpOptions, write_timeout: Duration) -> io::Result<()> {
        self.set_nonblocking(false)?;
        match self {
            Self::Tcp(socket, _) => tcp.apply(&socket2::SockRef::from(&**socket), write_timeout),
            #[cfg(unix)]
            Self::Unix(_) => Ok(()),
        }
    }
}

impl Read for &Endpoint {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        each!(self, s => s.read(buf))
    }
}

impl Write for &Endpoint {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        each!(self, s => s.write(data))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Stream for &Endpoint {
    fn read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        each!(self, s => s.set_read_timeout(Some(timeout)))
    }
    fn write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        each!(self, s => s.set_write_timeout(Some(timeout)))
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

pub(crate) enum Source {
    Tcp(TcpListener, Security),
    #[cfg(unix)]
    #[cfg_attr(not(feature = "web"), allow(dead_code))]
    Unix(UnixListener),
}

impl Source {
    #[cfg(any(unix, windows))]
    pub(super) fn poll_fd(&self) -> rustix::event::PollFd<'_> {
        use rustix::event::{PollFd, PollFlags};
        match self {
            Self::Tcp(listener, _) => PollFd::new(listener, PollFlags::IN),
            #[cfg(unix)]
            Self::Unix(listener) => PollFd::new(listener, PollFlags::IN),
        }
    }

    pub(super) fn prepare(&self) -> io::Result<()> {
        match self {
            Self::Tcp(listener, _) => listener.set_nonblocking(true),
            #[cfg(unix)]
            Self::Unix(listener) => listener.set_nonblocking(true),
        }
    }
    pub(super) fn accept(&self) -> io::Result<(Endpoint, Peer)> {
        match self {
            Self::Tcp(listener, security) => listener.accept().map(|(s, peer)| {
                (
                    Endpoint::Tcp(Arc::new(s), security.clone()),
                    Peer::Tcp(peer),
                )
            }),
            #[cfg(unix)]
            Self::Unix(listener) => listener
                .accept()
                .map(|(s, _)| (Endpoint::Unix(Arc::new(s)), Peer::Unix)),
        }
    }
}

#[cfg(unix)]
pub(crate) fn recv_now(socket: impl std::os::fd::AsFd, buf: &mut [u8]) -> io::Result<usize> {
    rustix::net::recv(socket, buf, rustix::net::RecvFlags::DONTWAIT)
        .map(|(n, _)| n)
        .map_err(Into::into)
}

#[cfg(windows)]
pub(crate) fn recv_now(mut socket: &TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    if buf.is_empty() {
        return Ok(0);
    }
    let mut fds = [PollFd::new(socket, PollFlags::IN)];
    // The driver is the sole reader. Readability cannot be consumed by
    // another operation, and concurrent shutdown turns the read into EOF
    // or a socket error. The descriptor remains in blocking mode.
    if poll(&mut fds, Some(&Timespec::default()))? == 0 {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    socket.read(buf)
}

/// A pair of pollable wake sockets for Winsock. Only the private writer can
/// enqueue bytes, and the stream retains them until the poller drains them.
#[cfg(windows)]
pub(crate) fn wake_pair() -> io::Result<(std::net::TcpStream, std::net::TcpStream)> {
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .or_else(|_| TcpListener::bind((Ipv6Addr::LOCALHOST, 0)))?;
    let writer = TcpStream::connect(listener.local_addr()?)?;
    let (reader, peer) = listener.accept()?;
    if peer != writer.local_addr()? {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "unexpected peer on TCP wake socket",
        ));
    }
    writer.set_nodelay(true)?;
    reader.set_nonblocking(true)?;
    writer.set_nonblocking(true)?;
    Ok((reader, writer))
}
