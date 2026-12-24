//! The sockets the blocking drivers work on, whatever their address family.
//!
//! All of them are non-blocking for as long as a driver has them, and every
//! wait is a `poll` for readiness. The socket's own timeouts would not do:
//! Windows leaves a socket unusable once one of them ran out. Nor would a
//! flag per call, since macOS ignores `MSG_DONTWAIT` in a send.
use super::{Duration, Read, Shutdown, Stream, TcpStream, Write, io};
use crate::{Peer, time::MAX_WAIT};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fd::AsFd,
};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::{net::TcpListener, sync::Arc};

/// How often a wait that nothing wakes looks for a reason to end.
pub(crate) const SAMPLE: Duration = Duration::from_millis(100);

/// The longest wait at a time. Shutting a socket ends no wait for it on
/// Windows, so whoever waits there has to look up now and then.
const STEP: Duration = if cfg!(windows) { SAMPLE } else { MAX_WAIT };

/// The most to hand the system in one write. Winsock can take a send whole, of
/// whatever size, although there is little room. What it has taken is beyond
/// every budget: no timeout sees that the peer takes none of it, and it is the
/// system's memory.
pub(crate) const MOST: usize = if cfg!(windows) { 1 << 16 } else { usize::MAX };

/// As much of `data` as goes into one write.
pub(crate) fn first(data: &[u8]) -> &[u8] {
    data.chunks(MOST).next().unwrap_or(data)
}

/// How long to leave a socket alone that cannot be waited for.
pub(crate) const PACE: Duration = Duration::from_millis(10);

/// Whether a poll for room came back for the end of the peer's input alone.
/// Winsock reports that whatever it is asked for, and at once every time, so
/// nothing waits for room after it. Elsewhere a hangup is that of both sides.
pub(crate) fn no_room_yet(events: PollFlags) -> bool {
    cfg!(windows) && events == PollFlags::HUP
}

/// Input to read. Winsock counts urgent data in `POLLIN`, which no ordinary
/// read takes, so a wait would end at once for as long as it is there.
pub(crate) const READABLE: PollFlags = if cfg!(windows) {
    PollFlags::RDNORM
} else {
    PollFlags::IN
};

/// A timeout as the system takes it, a day at most: old Linux kernels refuse
/// one past 24 days.
pub(crate) fn timespec(timeout: Duration) -> Timespec {
    Timespec::try_from(timeout.min(MAX_WAIT)).expect("timeout is capped at a day")
}

/// Wait until `socket` may be ready, `limit` at most. False can come back
/// early. An error or a hangup counts as ready: the next call says which.
pub(crate) fn wait(socket: &impl AsFd, flags: PollFlags, limit: Duration) -> io::Result<bool> {
    let timeout = timespec(limit.min(STEP));
    let mut fds = [PollFd::new(socket, flags)];
    let start = std::time::Instant::now();
    let ready = poll(&mut fds, Some(&timeout))? != 0;
    if ready && flags == PollFlags::OUT && no_room_yet(fds[0].revents()) {
        std::thread::sleep(limit.saturating_sub(start.elapsed()).min(PACE));
        return Ok(false);
    }
    Ok(ready)
}

/// Do `op` on a non-blocking socket, and once more after a [`wait`] if it has
/// to. [`WouldBlock`](io::ErrorKind::WouldBlock) can come back early too.
fn once_ready<T>(
    socket: &impl AsFd,
    flags: PollFlags,
    limit: Duration,
    mut op: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    match op() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock && !limit.is_zero() => {
            if wait(socket, flags, limit)? {
                op()
            } else {
                Err(error)
            }
        }
        result => result,
    }
}

pub(crate) fn read<S: AsFd>(mut socket: &S, buf: &mut [u8], limit: Duration) -> io::Result<usize>
where
    for<'a> &'a S: Read,
{
    let fd = socket;
    once_ready(fd, READABLE, limit, || socket.read(buf))
}

pub(crate) fn write<S: AsFd>(mut socket: &S, data: &[u8], limit: Duration) -> io::Result<usize>
where
    for<'a> &'a S: Write,
{
    let fd = socket;
    once_ready(fd, PollFlags::OUT, limit, || socket.write(first(data)))
}

/// A socket that lingers makes whoever closes it wait, past every budget of the
/// driver's, and Winsock does not close a non-blocking one at all then.
/// A linger time of zero, which resets, is no wait and stays.
pub(crate) fn no_linger(socket: &socket2::SockRef<'_>) -> io::Result<()> {
    if socket.linger()?.is_some_and(|time| !time.is_zero()) {
        linger(socket, None)?;
    }
    Ok(())
}

/// One that macOS refuses because the connection is over is no failure: nothing is
/// left to wait for or to reset, and the next read says how it ended.
fn linger(socket: &socket2::SockRef<'_>, time: Option<Duration>) -> io::Result<()> {
    #[expect(clippy::disallowed_methods, reason = "a refusal is dealt with here")]
    match socket.set_linger(time) {
        Err(error) if crate::refused_as_over(&error) => Ok(()),
        result => result,
    }
}

/// A connected socket for [`serve_connection`](super::serve_connection), here
/// or in `web`. It is non-blocking in here, and so is every clone of it: leave
/// the mode alone until [`into_inner`](Self::into_inner). A TCP linger time
/// other than zero is turned off for good, except on macOS if the connection is
/// over already. Shutting a clone down ends whatever the driver waits for.
#[derive(Debug)]
pub struct Socket<S = TcpStream>(S);

mod family {
    use super::{Shutdown, TcpStream, io, no_linger};

    /// The sockets a [`Socket`](super::Socket) can hold.
    pub trait Family {
        fn prepare(&self) -> io::Result<()>;
        fn set_nonblocking(&self, on: bool) -> io::Result<()>;
        fn end_writing(&self) -> io::Result<()>;
    }
    impl Family for TcpStream {
        fn prepare(&self) -> io::Result<()> {
            no_linger(&self.into())
        }
        fn set_nonblocking(&self, on: bool) -> io::Result<()> {
            self.set_nonblocking(on)
        }
        fn end_writing(&self) -> io::Result<()> {
            self.shutdown(Shutdown::Write)
        }
    }
    #[cfg(unix)]
    impl Family for super::UnixStream {
        fn prepare(&self) -> io::Result<()> {
            Ok(())
        }
        fn set_nonblocking(&self, on: bool) -> io::Result<()> {
            self.set_nonblocking(on)
        }
        fn end_writing(&self) -> io::Result<()> {
            self.shutdown(Shutdown::Write)
        }
    }
}
use family::Family;

impl<S: Family> Socket<S> {
    pub fn new(socket: S) -> io::Result<Self> {
        socket.prepare()?;
        socket.set_nonblocking(true)?;
        Ok(Self(socket))
    }
    pub fn get_ref(&self) -> &S {
        &self.0
    }
    /// The socket, blocking again.
    pub fn into_inner(self) -> io::Result<S> {
        self.0.set_nonblocking(false)?;
        Ok(self.0)
    }
    /// The socket as it is in here, for another owner that knows.
    #[cfg(feature = "tls")]
    pub(crate) fn release(self) -> S {
        self.0
    }
}

impl<S: Family + AsFd> Stream for Socket<S>
where
    for<'a> &'a S: Read + Write,
{
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, _: Duration) -> io::Result<usize> {
        read(&self.0, buf, wait)
    }
    fn write_within(&mut self, data: &[u8], left: Duration) -> io::Result<usize> {
        write(&self.0, data, left)
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
        self.0.end_writing()
    }
}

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
            // shutdown cannot wake a read, so rely on the steps of its wait.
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
                let $socket: &TcpStream = socket;
                $result
            }
            #[cfg(unix)]
            Endpoint::Unix(socket) => {
                let $socket: &UnixStream = socket;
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
    /// End what the connection waits for. Whether both sides are shut now. If
    /// not, there is still a goodbye to say.
    pub fn wake(&self, force: bool) -> bool {
        match self.security().wake(force) {
            Some(Shutdown::Both) => self.end(),
            Some(how) => {
                drop(self.shutdown(how));
                false
            }
            None => false,
        }
    }
    /// Shut both sides. If the peer has closed its own, macOS refuses to shut
    /// the two together and leaves the other one open, and with it whoever
    /// waits for room. Whether both are shut now, by whomever.
    pub fn end(&self) -> bool {
        let shut = |result: io::Result<()>| match result {
            Ok(()) => true,
            Err(error) => error.kind() == io::ErrorKind::NotConnected,
        };
        match self.shutdown(Shutdown::Both) {
            Ok(()) => true,
            Err(error) => {
                let write = shut(self.shutdown(Shutdown::Write));
                shut(Err(error)) && write
            }
        }
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        each!(self, s => s.shutdown(how))
    }
    /// The descriptor, for the poller.
    #[cfg(all(unix, feature = "web"))]
    #[allow(dead_code, reason = "for epoll and kqueue, where they exist")]
    pub(crate) fn fd(&self) -> rustix::fd::BorrowedFd<'_> {
        each!(self, s => s.as_fd())
    }
    #[cfg(feature = "web")]
    #[allow(
        dead_code,
        reason = "for the poll fallback, where epoll and kqueue are missing"
    )]
    pub(crate) fn poll_fd(&self, flags: PollFlags) -> PollFd<'_> {
        each!(self, s => PollFd::new(s, flags))
    }
    /// Write what there is room for without waiting. `None` if there is none,
    /// and never zero of something.
    #[cfg(feature = "web")]
    pub(crate) fn try_write(&self, data: &[u8]) -> io::Result<Option<usize>> {
        loop {
            return match each!(self, s => write(s, data, Duration::ZERO)) {
                Ok(0) if !data.is_empty() => Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            };
        }
    }
    #[cfg(feature = "web")]
    pub(crate) fn wait_for_room(&self, limit: Duration) -> io::Result<bool> {
        each!(self, s => wait(s, PollFlags::OUT, limit))
    }
    /// Read what is there without waiting. `None` if nothing is.
    pub(crate) fn try_read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            return match each!(self, s => read(s, buf, Duration::ZERO)) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            };
        }
    }
    /// End the connection with a reset when it is closed.
    #[cfg(feature = "stub")]
    pub(crate) fn reset_on_close(&self) -> io::Result<()> {
        each!(self, s => linger(&s.into(), Some(Duration::ZERO)))
    }
    pub(super) fn setup(&self, tcp: crate::TcpOptions, write_timeout: Duration) -> io::Result<()> {
        each!(self, s => s.set_nonblocking(true))?;
        match self {
            Self::Tcp(socket, _) => tcp.apply(&socket2::SockRef::from(&**socket), write_timeout),
            #[cfg(unix)]
            Self::Unix(_) => Ok(()),
        }
    }
}

impl Stream for &Endpoint {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, _: Duration) -> io::Result<usize> {
        each!(self, s => read(s, buf, wait))
    }
    fn write_within(&mut self, data: &[u8], left: Duration) -> io::Result<usize> {
        each!(self, s => write(s, data, left))
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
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
    pub(super) fn poll_fd(&self) -> PollFd<'_> {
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
                // It came with the listener's setting, perhaps before this
                // server had the listener. Whatever goes wrong with one
                // connection is no failure of the listener.
                drop(no_linger(&(&s).into()));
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

/// A full wake socket is already readable. An interrupted send may
/// have queued nothing, leaving a poll with no deadline asleep.
#[cfg(any(unix, windows, feature = "web"))]
pub(crate) fn send_wakeup(mut send: impl FnMut() -> io::Result<usize>) {
    while matches!(send(), Err(error) if error.kind() == io::ErrorKind::Interrupted) {}
}

#[cfg(all(test, any(unix, windows, feature = "web")))]
#[test]
fn web_driver_interrupted_wakeup_is_retried_until_sent_or_full() {
    for last in [Ok(1), Err(io::ErrorKind::WouldBlock.into())] {
        let mut attempts = [Err(io::ErrorKind::Interrupted.into()), last].into_iter();
        send_wakeup(|| attempts.next().expect("one retry"));
        assert_eq!(attempts.len(), 0);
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
    #[expect(clippy::disallowed_methods, reason = "both ends are held here")]
    writer.set_nodelay(true)?;
    reader.set_nonblocking(true)?;
    writer.set_nonblocking(true)?;
    Ok((reader, writer))
}

/// Fill a socket whose peer reads nothing, until its system takes no more
/// either, not even one byte: macOS refuses a large write while there is still
/// room for a small one.
#[cfg(all(test, feature = "web"))]
pub(crate) fn fill(mut socket: &TcpStream) {
    use std::time::Instant;
    let full = |error: &io::Error| error.kind() == io::ErrorKind::WouldBlock;
    let start = Instant::now();
    let mut quiet = start;
    loop {
        assert!(start.elapsed() < Duration::from_secs(5), "it never fills");
        let written = match socket.write(&[0; 1 << 16]) {
            Err(error) if full(&error) => socket.write(&[0]),
            result => result,
        };
        match written {
            // Only a refusal ends it, however late that comes.
            Err(error) if full(&error) => {
                if quiet.elapsed() >= SAMPLE * 3 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            result => {
                assert!(result.unwrap() > 0);
                quiet = Instant::now();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn pair() -> (TcpStream, Socket) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (peer, Socket::new(listener.accept().unwrap().0).unwrap())
    }

    /// Nothing is lost to a wait that ran out, in either direction.
    #[test]
    fn a_socket_goes_on_after_a_wait_ran_out() {
        let short = Duration::from_millis(30);
        let (mut peer, mut socket) = pair();
        let mut buf = [0; 8];
        let end = crate::time::Deadline::after(Instant::now(), short);
        let left = || crate::time::left(end, Instant::now());
        let error =
            crate::time::retry(left, |left| socket.read_within(&mut buf, left, left)).unwrap_err();
        assert!(crate::time::is_expired(&error) && end.passed(Instant::now()));
        peer.write_all(b"in").unwrap();
        let n = socket
            .read_within(&mut buf, Duration::MAX, Duration::MAX)
            .unwrap();
        assert_eq!(&buf[..n], b"in");

        let block = vec![7; 1 << 16];
        let mut sent = 0;
        let error = loop {
            match socket.write_within(&block, short) {
                Ok(n) => sent += n,
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            peer.read_to_end(&mut got).unwrap();
            got
        });
        let left = || Ok(Duration::MAX);
        sent += crate::time::retry(left, |left| socket.write_within(&block, left)).unwrap();
        socket.finish_writing(Duration::MAX).unwrap();
        let got = reader.join().unwrap();
        assert!(got.len() == sent && got.iter().all(|b| *b == 7));
    }

    #[test]
    fn a_socket_comes_back_blocking() {
        let (_peer, socket) = pair();
        let mut socket = socket.into_inner().unwrap();
        let short = Duration::from_millis(30);
        #[expect(
            clippy::disallowed_methods,
            reason = "the peer is held here, and it is about the calls of the system"
        )]
        socket.set_read_timeout(Some(short)).unwrap(); // held-peer
        let start = Instant::now();
        assert!(socket.read(&mut [0; 8]).is_err());
        assert!(start.elapsed() >= short / 2, "it did not wait");
    }

    #[test]
    fn no_socket_lingers() {
        let (_peer, socket) = pair();
        let socket = socket.into_inner().unwrap();
        for (set, kept) in [(5, None), (0, Some(Duration::ZERO))] {
            let set = Some(Duration::from_secs(set));
            #[expect(clippy::disallowed_methods, reason = "the peer is held here")]
            socket2::SockRef::from(&socket).set_linger(set).unwrap();
            let clone = Socket::new(socket.try_clone().unwrap()).unwrap();
            let linger = socket2::SockRef::from(clone.get_ref()).linger().unwrap();
            assert_eq!(linger, kept);
        }

        // Also one that was connected before the listener got here.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        #[expect(clippy::disallowed_methods, reason = "a listener has no peer")]
        socket2::SockRef::from(&listener)
            .set_linger(Some(Duration::from_secs(5)))
            .unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert!(wait(&listener, PollFlags::IN, Duration::from_secs(5)).unwrap());
        let source = Source::Tcp(listener, Security::Plain);
        source.prepare().unwrap();
        let (socket, _) = source.accept().unwrap();
        let linger = each!(&socket, s => socket2::SockRef::from(s).linger()).unwrap();
        assert_eq!(linger, None);
    }

    /// macOS takes no option of it any more. The driver finds the end all the same.
    #[cfg(unix)]
    #[test]
    fn a_connection_that_is_over_is_set_up_without_a_failure() {
        let (peer, socket) = pair();
        let socket = socket.into_inner().unwrap();
        linger(&(&socket).into(), Some(Duration::from_secs(5))).unwrap();
        drop(peer);
        // Once the peer's end is here, this shuts the other direction as well.
        assert_eq!((&socket).read(&mut [0]).unwrap(), 0);
        socket.shutdown(Shutdown::Write).unwrap();
        let mut socket = Socket::new(socket).unwrap();
        let limit = Duration::from_secs(5);
        // Or macOS has refused nothing, and this shows nothing there.
        let lingers = socket2::SockRef::from(socket.get_ref()).linger().unwrap();
        assert_eq!(lingers.is_some(), cfg!(target_vendor = "apple"));
        assert_eq!(socket.read_within(&mut [0], limit, limit).unwrap(), 0);
        let tcp = crate::TcpOptions {
            keepalive: Some(limit),
            user_timeout_floor: Some(limit),
        };
        let endpoint = Endpoint::Tcp(Arc::new(socket.0), Security::Plain);
        endpoint.setup(tcp, limit).unwrap();
        #[cfg(feature = "stub")]
        endpoint.reset_on_close().unwrap();
    }

    /// Also of a writer whose peer has closed its own side, and takes nothing.
    #[test]
    fn a_forced_end_reaches_a_writer_after_the_peers_fin() {
        let (peer, socket) = pair();
        let socket = Endpoint::Tcp(Arc::new(socket.0), Security::Plain);
        peer.shutdown(Shutdown::Write).unwrap();
        let limit = Duration::from_secs(5);
        let within = move || {
            let end = crate::time::Deadline::after(Instant::now(), limit);
            move || crate::time::left(end, Instant::now())
        };
        let read = |left| (&socket).read_within(&mut [0], left, left);
        assert_eq!(crate::time::retry(within(), read).unwrap(), 0);
        let writer = socket.clone();
        let (full, blocked) = std::sync::mpsc::channel();
        let waiting = std::thread::spawn(move || {
            let block = [0; 1 << 16];
            // The peer's system may go on taking some of it.
            loop {
                let short = Duration::from_millis(90);
                match (&writer).write_within(&block, short) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    result => assert!(result.unwrap() > 0),
                }
            }
            full.send(()).unwrap();
            let left = within();
            loop {
                let write = |left| (&writer).write_within(&block, left);
                if let Err(error) = crate::time::retry(&left, write) {
                    return error;
                }
            }
        });
        blocked.recv_timeout(limit).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(socket.wake(true));
        let error = waiting.join().unwrap();
        assert!(!crate::time::is_expired(&error), "{error:?}");
        assert!((&socket).write_within(b"x", Duration::ZERO).is_err());
        // Whoever comes second finds it done.
        assert!(socket.wake(true));
    }

    #[test]
    fn a_shutdown_elsewhere_ends_a_wait() {
        let (_peer, mut socket) = pair();
        let handle = socket.get_ref().try_clone().unwrap();
        let waiting = std::thread::spawn(move || {
            crate::time::retry(
                || Ok(Duration::MAX),
                |left| socket.read_within(&mut [0; 8], left, left),
            )
        });
        std::thread::sleep(Duration::from_millis(20));
        handle.shutdown(Shutdown::Both).unwrap();
        assert_eq!(waiting.join().unwrap().unwrap(), 0);
    }
}
