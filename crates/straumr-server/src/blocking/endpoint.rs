//! The sockets the blocking drivers work on, whatever their address family.
//!
//! All of them are non-blocking for as long as a driver has them, and every
//! wait is a `poll` for readiness. The socket's own timeouts would not do:
//! Windows leaves a socket unusable once one of them ran out. Nor would a
//! flag per call, since macOS ignores `MSG_DONTWAIT` in a send.
use super::{Duration, Shutdown, Stream, TcpStream, io};
#[cfg(feature = "web")]
pub(crate) use crate::tuning::PACE;
use rustix::event::{PollFd, PollFlags};
#[cfg(all(unix, feature = "web"))]
use std::os::unix::net::UnixStream;
use std::sync::Arc;
#[cfg(any(feature = "tls", feature = "web"))]
pub(crate) use straumr_host::SAMPLE;
pub(crate) use straumr_host::socket::{READABLE, at_once, first, timespec, wait};
use straumr_host::stream::transport::Woke;

/// Do `op` on a non-blocking socket, and once more after a [`wait`] if it has
/// to. [`WouldBlock`](io::ErrorKind::WouldBlock) can come back early too.
fn once_ready<S: straumr_host::socket::Socket, T>(
    socket: &S,
    flags: PollFlags,
    limit: Duration,
    mut op: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    match op() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock && !limit.is_zero() => {
            if wait(socket, flags, limit)? == Woke::MaybeReady {
                op()
            } else {
                Err(error)
            }
        }
        result => result,
    }
}

pub(crate) fn read<S: straumr_host::socket::Socket>(
    socket: &S,
    buf: &mut [u8],
    limit: Duration,
) -> io::Result<usize> {
    once_ready(socket, READABLE, limit, || socket.read(buf))
}

pub(crate) fn write<S: straumr_host::socket::Socket>(
    socket: &S,
    data: &[u8],
    limit: Duration,
) -> io::Result<usize> {
    once_ready(socket, PollFlags::OUT, limit, || socket.write(first(data)))
}

/// Whether the system has sent all that was written to a connected socket, since the peer had
/// room for it. A write that returns has only moved the bytes to the system, which can hold more of
/// them than a slow peer takes in a long time.
///
/// Linux and Android say that of TCP. Elsewhere this is whether the socket has room
/// again, which a peer that takes nothing sees to that it has not. An error counts as sent: the
/// next write says which it is.
pub(crate) fn has_left(socket: &impl rustix::fd::AsFd) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(unsent) = unsent(socket) {
        return unsent == 0;
    }
    let mut fds = [PollFd::new(socket, PollFlags::OUT)];
    // real-time: it waits for nothing.
    match rustix::event::poll(&mut fds, Some(&timespec(Duration::ZERO))) {
        Ok(ready) => ready != 0 && !straumr_host::socket::no_room_yet(fds[0].revents()),
        Err(_) => false,
    }
}

/// How much TCP has yet to send for the first time. None of any other socket.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
fn unsent(socket: &impl rustix::fd::AsFd) -> Option<std::ffi::c_int> {
    use rustix::ioctl::{Getter, Opcode, ioctl};
    /// `SIOCOUTQNSD` of `linux/sockios.h`, the same on every architecture.
    const UNSENT: Opcode = 0x894B;
    // SAFETY: the system writes one `int` for this code, and only if it succeeds. A socket that does
    // not know the code refuses it.
    unsafe { ioctl(socket, Getter::<UNSENT, std::ffi::c_int>::new()) }.ok()
}

/// If the connection is over nothing is left to wait for or to reset.
#[cfg(any(feature = "stub", all(test, unix)))]
fn linger(socket: &socket2::SockRef<'_>, time: Option<Duration>) -> io::Result<()> {
    #[expect(clippy::disallowed_methods, reason = "a refusal is dealt with here")]
    let set = socket.set_linger(time);
    straumr_host::socket::set_option(straumr_host::failure::OptionName::Linger, set).map(drop)
}

/// A connected socket for [`serve_connection`](super::serve_connection), here
/// or in `web`. It is non-blocking in here, and so is every clone of it: leave
/// the mode alone until [`into_inner`](Self::into_inner). A TCP linger time
/// other than zero is turned off for good, except on macOS if the connection is
/// over already. Keep SO_RCVLOWAT at one and never wrap a duplicate that
/// could be handed back to blocking code while this wrapper is live. Shutting a clone down ends whatever the driver waits for.
#[derive(Debug)]
pub struct Socket<S = TcpStream>(straumr_host::socket::Prepared<S>);

impl<S: straumr_host::socket::Socket> Socket<S> {
    pub fn new(socket: S) -> io::Result<Self> {
        straumr_host::socket::Prepared::new(socket).map(Self)
    }
    pub fn get_ref(&self) -> &S {
        self.0.get_ref()
    }
    /// The socket, blocking again. If the system refuses that, this comes back as it was.
    pub fn into_inner(self) -> Result<S, straumr_host::socket::NotRestored<Self>> {
        self.0.into_inner().map_err(|refusal| refusal.map(Self))
    }
    /// The socket as it is in here, for another owner that knows.
    #[cfg(feature = "tls")]
    pub(crate) fn release(self) -> S {
        self.0.release()
    }
}

impl<S: straumr_host::socket::Socket> Stream for Socket<S> {
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        _: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        read(self.get_ref(), buf, wait)
    }
    fn write_within(
        &mut self,
        data: &[u8],
        left: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        let left = left.left();
        write(
            self.get_ref(),
            data,
            left.capped(straumr_base::time::MAX_WAIT),
        )
    }
    fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        crate::goodbye::WriteEnd::send(|| self.0.end_writing())
    }
    fn has_left(&self) -> bool {
        has_left(self.get_ref())
    }
    fn write_policy(&self) -> super::WritePolicy {
        super::WritePolicy::Sliced
    }
}

/// What of a socket is shut to end whatever waits for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WakeBy {
    Both,
    #[cfg(all(feature = "tls", not(windows)))]
    ReadSide,
    /// Nothing. The waits are made in steps, and it is looked for between them.
    #[cfg(all(feature = "tls", windows))]
    Steps,
}
impl WakeBy {
    fn side(self) -> Shut {
        match self {
            Self::Both => Shut::Both,
            #[cfg(all(feature = "tls", not(windows)))]
            Self::ReadSide => Shut::Read,
            #[cfg(all(feature = "tls", windows))]
            Self::Steps => Shut::Nothing,
        }
    }
}

/// Cumulative effect of successful wake operations, ordered by what is shut.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Shut {
    Nothing,
    #[cfg(any(test, all(feature = "tls", not(windows))))]
    Read,
    Both,
}

/// A read-side interruption still owes the peer a goodbye. macOS may
/// refuse Both after a half close, so always try Write then as well.
fn interrupt(how: Shut, mut shutdown: impl FnMut(Shutdown) -> io::Result<()>) -> io::Result<Shut> {
    let mut finish = |side| straumr_host::stream::WriteEnd::finish(|| shutdown(side));
    match how {
        Shut::Nothing => Ok(Shut::Nothing),
        Shut::Both => {
            match finish(Shutdown::Both) {
                Ok(straumr_host::stream::WriteEnd::Sent) => {}
                Ok(straumr_host::stream::WriteEnd::Disconnected(_)) => {
                    finish(Shutdown::Write)?;
                }
                Err(first) => {
                    drop(finish(Shutdown::Write));
                    return Err(first);
                }
            }
            Ok(Shut::Both)
        }
        #[cfg(any(test, all(feature = "tls", not(windows))))]
        Shut::Read => finish(Shutdown::Read).map(|_| Shut::Read),
    }
}

/// A connected socket. Clones share one descriptor.
#[derive(Clone)]
pub(crate) enum Endpoint {
    Tcp(Arc<TcpStream>),
    #[cfg(all(unix, feature = "web"))]
    Unix(Arc<UnixStream>),
}

macro_rules! each {
    ($endpoint:expr, $socket:ident => $result:expr) => {
        match $endpoint {
            Endpoint::Tcp(socket) => {
                let $socket: &TcpStream = socket;
                $result
            }
            #[cfg(all(unix, feature = "web"))]
            Endpoint::Unix(socket) => {
                let $socket: &UnixStream = socket;
                $result
            }
        }
    };
}

impl Endpoint {
    #[cfg(all(test, feature = "web"))]
    pub(crate) fn test_tcp(&self) -> &TcpStream {
        match self {
            Self::Tcp(socket) => socket,
            #[cfg(unix)]
            Self::Unix(_) => panic!("expected a test connection in a TCP socket"),
        }
    }

    /// End what the connection waits for. Whether both sides are shut now. If
    /// not, there is still a goodbye to say.
    pub fn wake(&self, by: WakeBy) -> io::Result<Shut> {
        interrupt(by.side(), |how| self.shutdown(how))
    }
    /// Best effort when the connection has already ended.
    #[cfg(feature = "web")]
    pub fn end(&self) {
        let _ended = self.wake(WakeBy::Both);
    }

    /// See [`has_left`].
    pub(crate) fn has_left(&self) -> bool {
        each!(self, s => has_left(s))
    }
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        each!(self, s => s.shutdown(how))
    }
    /// The descriptor, for the poller.
    #[cfg(all(
        feature = "web",
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )
    ))]
    pub(crate) fn fd(&self) -> rustix::fd::BorrowedFd<'_> {
        use rustix::fd::AsFd;
        each!(self, s => s.as_fd())
    }
    pub(crate) fn poll_fd(&self, flags: PollFlags) -> PollFd<'_> {
        each!(self, s => PollFd::new(s, flags))
    }
    /// Write what there is room for without waiting. `None` if there is none,
    /// and never zero of something.
    #[cfg(feature = "web")]
    pub(crate) fn try_write(&self, data: &[u8]) -> io::Result<Option<usize>> {
        match at_once(|| each!(self, s => write(s, data, Duration::ZERO))) {
            Ok(0) if !data.is_empty() => Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
    /// How long to wait for room at a time where nobody may be told that there will
    /// be none, see [`room_step`](straumr_host::socket::room_step). For a TCP socket
    /// the poller needs no such look: whoever of this server ends one tells it.
    #[cfg(feature = "web")]
    pub(crate) fn room_look(&self) -> straumr_base::time::Timeout {
        match self {
            Self::Tcp(..) => straumr_base::time::Timeout::Off,
            #[cfg(all(unix, feature = "web"))]
            Self::Unix(socket) => {
                straumr_base::time::Timeout::After(straumr_host::socket::room_step(&**socket))
            }
        }
    }
    #[cfg(feature = "web")]
    pub(crate) fn wait_for_room(&self, limit: Duration) -> io::Result<Woke> {
        self.wait(PollFlags::OUT, limit)
    }
    /// See [`wait`](straumr_host::socket::wait), also for how early it can come back.
    #[cfg(any(feature = "tls", feature = "web"))]
    pub(crate) fn wait(&self, flags: PollFlags, limit: Duration) -> io::Result<Woke> {
        each!(self, s => wait(s, flags, limit))
    }
    /// Read what is there without waiting. `None` if nothing is.
    pub(crate) fn try_read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match at_once(|| each!(self, s => read(s, buf, Duration::ZERO))) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
    /// End the connection with a reset when it is closed.
    #[cfg(feature = "stub")]
    pub(crate) fn reset_on_close(&self) -> io::Result<()> {
        each!(self, s => linger(&s.into(), Some(Duration::ZERO)))
    }
    #[cfg(feature = "web")]
    pub(crate) fn write_policy(
        &self,
        tcp: crate::TcpOptions,
        timeout: straumr_base::time::Timeout,
    ) -> io::Result<()> {
        match self {
            Self::Tcp(socket) => tcp.apply_write(&socket2::SockRef::from(&**socket), timeout),
            #[cfg(all(unix, feature = "web"))]
            Self::Unix(_) => Ok(()),
        }
    }
    pub(super) fn setup(
        &self,
        tcp: crate::TcpOptions,
        write_timeout: straumr_base::time::Timeout,
    ) -> io::Result<()> {
        straumr_host::failure::SocketOperation::Nonblocking
            .check(each!(self, s => s.set_nonblocking(true)))?;
        match self {
            Self::Tcp(socket) => tcp.apply(&socket2::SockRef::from(&**socket), write_timeout),
            #[cfg(all(unix, feature = "web"))]
            Self::Unix(_) => Ok(()),
        }
    }
}

impl Stream for &Endpoint {
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        _: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        each!(self, s => read(s, buf, wait))
    }
    fn write_within(
        &mut self,
        data: &[u8],
        left: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        let left = left.left();
        each!(self, s => write(s, data, left.capped(straumr_base::time::MAX_WAIT)))
    }
    fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
        crate::goodbye::WriteEnd::send(|| self.shutdown(Shutdown::Write))
    }
    fn has_left(&self) -> bool {
        Endpoint::has_left(self)
    }
    fn write_policy(&self) -> super::WritePolicy {
        super::WritePolicy::Sliced
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::Instant,
    };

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
        let end = crate::time::Deadline::after(straumr_base::time::Reading::system(), short);
        let left = || {
            crate::time::left(
                end,
                straumr_base::time::Reading::system(),
                crate::time::Budget::Write,
            )
        };
        let error = crate::time::retry(left, |left| {
            crate::time::attempt(socket.read_within(
                &mut buf,
                left.capped(straumr_base::time::MAX_WAIT),
                left.into(),
            ))
        })
        .unwrap_err();
        assert!(
            matches!(error, crate::time::Halt::Budget(_))
                && end
                    .passed(straumr_base::time::Reading::system())
                    .expect("one server clock")
        );
        peer.write_all(b"in").unwrap();
        let n = socket
            .read_within(
                &mut buf,
                straumr_base::time::MAX_WAIT,
                straumr_base::time::Remaining::Unlimited.into(),
            )
            .unwrap();
        assert_eq!(&buf[..n], b"in");

        let block = vec![7; 1 << 16];
        let mut sent = 0;
        let error = loop {
            match socket.write_within(&block, straumr_base::time::Remaining::For(short).into()) {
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
        let left = || Ok(straumr_base::time::Remaining::Unlimited);
        sent += crate::time::retry(left, |left| {
            crate::time::attempt(socket.write_within(&block, left.into()))
        })
        .unwrap();
        socket
            .finish_writing(straumr_base::time::Remaining::Unlimited.into())
            .unwrap();
        let got = reader.join().unwrap();
        assert!(got.len() == sent && got.iter().all(|b| *b == 7));
    }

    /// Whoever keeps the socket full has left something, also right behind a write that went well.
    #[test]
    fn a_socket_tells_when_all_of_it_has_left() {
        let (writer, mut peer) = straumr_test_host::Peer::backpressure();
        let socket = Socket::new(writer).unwrap();
        assert!(socket.has_left());
        let sent = straumr_test_base::fill(socket.get_ref());
        assert!(!socket.has_left());
        peer.read_exact(&mut vec![0; sent]).unwrap();
        straumr_test_wait::eventually("all of it", || socket.has_left());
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
        let mut fds = [PollFd::new(&listener, PollFlags::IN)];
        let limit = timespec(Duration::from_secs(5));
        assert_eq!(rustix::event::poll(&mut fds, Some(&limit)).unwrap(), 1);
        let source = crate::blocking::source::Source::Tcp(listener);
        source.prepare().unwrap();
        let (inbound, _) = source.accept().unwrap();
        crate::admission::AcceptedSocket::no_linger(&inbound).unwrap();
        let linger = each!(&inbound.endpoint(), s => socket2::SockRef::from(s).linger()).unwrap();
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
        let limit = straumr_test_wait::patience();
        // Or macOS has refused nothing, and this shows nothing there.
        let lingers = socket2::SockRef::from(socket.get_ref()).linger().unwrap();
        assert_eq!(lingers.is_some(), cfg!(target_vendor = "apple"));
        assert_eq!(
            socket
                .read_within(
                    &mut [0],
                    limit,
                    straumr_base::time::Remaining::For(limit).into()
                )
                .unwrap(),
            0
        );
        let tcp = crate::TcpOptions {
            keepalive: straumr_base::time::Timeout::After(limit),
            user_timeout_floor: limit,
        };
        let endpoint = Endpoint::Tcp(Arc::new(socket.0.release()));
        endpoint
            .setup(tcp, straumr_base::time::Timeout::After(limit))
            .unwrap();
        #[cfg(feature = "stub")]
        endpoint.reset_on_close().unwrap();
    }

    /// Also of a writer whose peer has closed its own side, and takes nothing.
    #[test]
    fn a_forced_end_reaches_a_writer_after_the_peers_fin() {
        let (peer, socket) = pair();
        let socket = Endpoint::Tcp(Arc::new(socket.0.release()));
        peer.shutdown(Shutdown::Write).unwrap();
        let limit = straumr_test_wait::patience();
        let within = move || {
            let end = crate::time::Deadline::after(straumr_base::time::Reading::system(), limit);
            move || {
                crate::time::left(
                    end,
                    straumr_base::time::Reading::system(),
                    crate::time::Budget::Write,
                )
            }
        };
        let read = |left: straumr_base::time::Remaining| {
            crate::time::attempt((&socket).read_within(&mut [0], left.capped(limit), left.into()))
        };
        assert_eq!(crate::time::retry(within(), read).unwrap(), 0);
        let writer = socket.clone();
        let (full, blocked) = std::sync::mpsc::channel();
        let waiting = std::thread::spawn(move || {
            let block = [0; 1 << 16];
            // The peer's system may go on taking some of it.
            loop {
                let short = Duration::from_millis(90);
                match (&writer)
                    .write_within(&block, straumr_base::time::Remaining::For(short).into())
                {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    result => assert!(result.unwrap() > 0),
                }
            }
            full.send(()).unwrap();
            let left = within();
            loop {
                let write = |left: straumr_base::time::Remaining| {
                    crate::time::attempt((&writer).write_within(&block, left.into()))
                };
                if let Err(error) = crate::time::retry(&left, write) {
                    return error;
                }
            }
        });
        blocked.recv_timeout(straumr_test_wait::patience()).unwrap();
        // It waits at the socket by then, and ends the same if not.
        // real-time: nothing tells when it does.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(socket.wake(WakeBy::Both).unwrap(), Shut::Both);
        let error = waiting.join().unwrap();
        assert!(!matches!(error, crate::time::Halt::Budget(_)), "{error:?}");
        assert!(
            (&socket)
                .write_within(
                    b"x",
                    straumr_base::time::Remaining::For(Duration::ZERO).into()
                )
                .is_err()
        );
        // Whoever comes second finds it done.
        assert_eq!(socket.wake(WakeBy::Both).unwrap(), Shut::Both);
    }

    /// Linux tells nobody who waits for room in a Unix socket that this side was shut
    /// down, or that the peer reads no more.
    #[cfg(unix)]
    #[test]
    fn a_unix_socket_that_is_shut_down_ends_a_wait_for_room() {
        // On macOS the peer's end of reading says nothing to whoever writes.
        for by_the_peer in [false, true]
            .into_iter()
            .take(if cfg!(target_os = "linux") { 2 } else { 1 })
        {
            let (near, far) = std::os::unix::net::UnixStream::pair().unwrap();
            let clone = near.try_clone().unwrap();
            let mut socket = Socket::new(near).unwrap();
            let full = loop {
                if let Err(error) = socket.write_within(
                    &[0; 1 << 16],
                    straumr_base::time::Remaining::For(Duration::ZERO).into(),
                ) {
                    break error;
                }
            };
            assert_eq!(full.kind(), io::ErrorKind::WouldBlock);
            let (begin, begun) = std::sync::mpsc::channel();
            let waiting = std::thread::spawn(move || {
                begin.send(()).unwrap();
                let end = crate::time::Deadline::after(
                    straumr_base::time::Reading::system(),
                    Duration::from_secs(10),
                );
                let left = || {
                    crate::time::left(
                        end,
                        straumr_base::time::Reading::system(),
                        crate::time::Budget::Write,
                    )
                };
                loop {
                    let write = |left: straumr_base::time::Remaining| {
                        crate::time::attempt(socket.write_within(&[0; 1 << 16], left.into()))
                    };
                    if let Err(error) = crate::time::retry(left, write) {
                        return error;
                    }
                }
            });
            begun.recv().unwrap();
            // real-time: as in the test above.
            std::thread::sleep(Duration::from_millis(50));
            if by_the_peer {
                far.shutdown(Shutdown::Read).unwrap();
            } else {
                clone.shutdown(Shutdown::Write).unwrap();
            }
            assert_eq!(waiting.join().unwrap().kind(), io::ErrorKind::BrokenPipe);
        }
    }

    #[test]
    fn a_shutdown_elsewhere_ends_a_wait() {
        let (_peer, mut socket) = pair();
        let handle = socket.get_ref().try_clone().unwrap();
        let waiting = std::thread::spawn(move || {
            crate::time::retry(
                || Ok(straumr_base::time::Remaining::Unlimited),
                |left| {
                    crate::time::attempt(socket.read_within(
                        &mut [0; 8],
                        left.capped(straumr_base::time::MAX_WAIT),
                        left.into(),
                    ))
                },
            )
        });
        // real-time: as in the tests above.
        std::thread::sleep(Duration::from_millis(20));
        handle.shutdown(Shutdown::Both).unwrap();
        assert_eq!(waiting.join().unwrap().unwrap(), 0);
    }

    #[test]
    fn shutdown_retries_and_disconnects_under_the_registry_lock() {
        let registry = crate::locks::RegistryLock::new(());
        let _held = registry.lock();
        let mut calls = [Shutdown::Both, Shutdown::Write, Shutdown::Write]
            .into_iter()
            .enumerate();
        let shut = interrupt(Shut::Both, |side| {
            let (index, expected) = calls.next().unwrap();
            assert_eq!(side, expected);
            Err(if index == 1 {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::NotConnected
            }
            .into())
        });
        assert_eq!(shut.unwrap(), Shut::Both);
        assert!(calls.next().is_none());
    }

    #[test]
    fn wake_keeps_unexpected_shutdown_errors() {
        use io::ErrorKind::{NotConnected, PermissionDenied};
        assert_eq!(
            interrupt(Shut::Both, |_| Err(NotConnected.into())).unwrap(),
            Shut::Both
        );
        for side in [Shutdown::Both, Shutdown::Write, Shutdown::Read] {
            let how = if side == Shutdown::Read {
                Shut::Read
            } else {
                Shut::Both
            };
            let result = interrupt(how, |at| {
                Err(if at == side {
                    PermissionDenied
                } else {
                    NotConnected
                }
                .into())
            });
            assert_eq!(result.unwrap_err().kind(), PermissionDenied);
        }
    }
}
