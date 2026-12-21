use crate::{DateCache, HttpDate};
use std::{
    cell::RefCell,
    io, thread,
    time::{Duration, SystemTime},
};

/// Keep system waits within the bounds accepted by older kernels.
pub(crate) const MAX_OS_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const MAX_IDLE_WAIT: Duration = Duration::from_secs(60 * 60);
pub(crate) const ACCEPT_RETRY: Duration = Duration::from_millis(25);

pub(crate) const DEFAULT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_LINGER_TIMEOUT: Duration = Duration::from_secs(1);
pub(crate) const DEFAULT_LINGER_BYTES: usize = 1024 * 1024;

thread_local! {
    static DATE: RefCell<DateCache> = const { RefCell::new(DateCache::new()) };
}

pub(crate) fn now() -> SystemTime {
    SystemTime::now()
}

pub(crate) fn date(time: SystemTime) -> HttpDate {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    DATE.with(|cache| *cache.borrow_mut().update(seconds))
}

#[derive(Clone, Copy, Default)]
pub(crate) struct AcceptBackoff {
    retry: Option<(std::time::Instant, Duration)>,
}

impl AcceptBackoff {
    pub(crate) fn remaining(self, now: std::time::Instant) -> Option<Duration> {
        let (start, delay) = self.retry?;
        delay
            .checked_sub(now.saturating_duration_since(start))
            .filter(|left| !left.is_zero())
    }

    /// Return whether this is the first failure since a successful accept.
    pub(crate) fn fail(&mut self, now: std::time::Instant, delay: Duration) -> bool {
        self.retry.replace((now, delay)).is_none()
    }
}

/// Socket timers can fire before the caller's deadline, including when the
/// deadline exceeds the longest timeout supported by the platform.
pub(crate) fn socket_attempt<T>(
    mut remaining: impl FnMut() -> io::Result<Duration>,
    mut attempt: impl FnMut(Duration) -> io::Result<io::Result<T>>,
) -> io::Result<T> {
    loop {
        let result = attempt(remaining()?.min(MAX_OS_TIMEOUT))?;
        match result {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                thread::sleep(remaining()?.min(Duration::from_millis(1)));
            }
            result => return result,
        }
    }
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
