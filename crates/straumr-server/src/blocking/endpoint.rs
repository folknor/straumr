//! The sockets a listener hands out, whatever their address family.
use super::{Duration, Read, Shutdown, Stream, TcpStream, Write, io};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::{
    net::{SocketAddr, TcpListener},
    sync::Arc,
};

/// A connected socket. Clones share one descriptor.
#[derive(Clone)]
pub(crate) enum Endpoint {
    Tcp(Arc<TcpStream>),
    #[cfg(unix)]
    Unix(Arc<UnixStream>),
}

macro_rules! each {
    ($endpoint:expr, $socket:ident => $result:expr) => {
        match $endpoint {
            Endpoint::Tcp(socket) => {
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
            Self::Tcp(socket) => socket.as_fd(),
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
            Self::Tcp(socket) => rustix::event::PollFd::new(&**socket, flags),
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
                Self::Tcp(socket) => recv_now(socket, buf),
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
            Self::Tcp(socket) => tcp.apply(&socket2::SockRef::from(&**socket), write_timeout),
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
    Tcp(TcpListener),
    #[cfg(unix)]
    #[cfg_attr(not(feature = "web"), allow(dead_code))]
    Unix(UnixListener),
}

impl Source {
    #[cfg(any(unix, windows))]
    pub(super) fn poll_fd(&self) -> rustix::event::PollFd<'_> {
        use rustix::event::{PollFd, PollFlags};
        match self {
            Self::Tcp(listener) => PollFd::new(listener, PollFlags::IN),
            #[cfg(unix)]
            Self::Unix(listener) => PollFd::new(listener, PollFlags::IN),
        }
    }

    pub(super) fn prepare(&self) -> io::Result<()> {
        match self {
            Self::Tcp(listener) => listener.set_nonblocking(true),
            #[cfg(unix)]
            Self::Unix(listener) => listener.set_nonblocking(true),
        }
    }
    /// The address is `None` on a Unix socket.
    pub(super) fn accept(&self) -> io::Result<(Endpoint, Option<SocketAddr>)> {
        match self {
            Self::Tcp(listener) => listener
                .accept()
                .map(|(s, peer)| (Endpoint::Tcp(Arc::new(s)), Some(peer))),
            #[cfg(unix)]
            Self::Unix(listener) => listener
                .accept()
                .map(|(s, _)| (Endpoint::Unix(Arc::new(s)), None)),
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
