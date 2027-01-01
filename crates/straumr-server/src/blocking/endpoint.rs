//! The sockets the blocking drivers work on, whatever their address family.
//!
//! All of them are non-blocking for as long as a driver has them, and every
//! wait is a `poll` for readiness. The socket's own timeouts would not do:
//! Windows leaves a socket unusable once one of them ran out. Nor would a
//! flag per call, since macOS ignores `MSG_DONTWAIT` in a send.
use super::{Duration, Shutdown, Stream, TcpStream, io};
#[cfg(feature = "web")]
pub(crate) use crate::tuning::PACE;
use crate::{ListenerTransport, ListensOn, Peer};
use rustix::event::{PollFd, PollFlags};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::{
    net::TcpListener,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Wake, Waker},
};
#[cfg(any(feature = "tls", feature = "web"))]
pub(crate) use straumr_host::SAMPLE;
pub(crate) use straumr_host::socket::{READABLE, at_once, first, timespec, wait};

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
            if wait(socket, flags, limit)? {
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
    straumr_host::socket::set_option(straumr_host::socket::OptionName::Linger, set).map(drop)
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
    /// The socket, blocking again.
    pub fn into_inner(self) -> io::Result<S> {
        self.0.into_inner()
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
        _: straumr_base::time::Remaining,
    ) -> io::Result<usize> {
        read(self.get_ref(), buf, wait)
    }
    fn write_within(
        &mut self,
        data: &[u8],
        left: straumr_base::time::Remaining,
    ) -> io::Result<usize> {
        write(
            self.get_ref(),
            data,
            left.capped(straumr_base::time::MAX_WAIT),
        )
    }
    fn flush_within(&mut self, _: straumr_base::time::Remaining) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: straumr_base::time::Remaining) -> io::Result<()> {
        crate::goodbye::WriteEnd::send(|| self.0.end_writing())
    }
    fn has_left(&self) -> bool {
        has_left(self.get_ref())
    }
    fn steps(&self) -> bool {
        true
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
    fn told(&self) -> crate::Security {
        match self {
            Self::Plain => crate::Security::Plain,
            #[cfg(feature = "tls")]
            Self::Tls(_) => crate::Security::Tls,
        }
    }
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

/// A read-side interruption still owes the peer a goodbye. macOS may
/// refuse Both after a half close, so always try Write then as well.
fn interrupt(
    how: Option<Shutdown>,
    mut shutdown: impl FnMut(Shutdown) -> io::Result<()>,
) -> io::Result<bool> {
    let mut finish = |side| straumr_host::stream::WriteEnd::finish(|| shutdown(side));
    match how {
        None => Ok(false),
        Some(Shutdown::Both) => {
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
            Ok(true)
        }
        Some(side) => finish(side).map(|_| false),
    }
}
#[test]
fn wake_keeps_unexpected_shutdown_errors() {
    use io::ErrorKind::{NotConnected, PermissionDenied};
    assert!(interrupt(Some(Shutdown::Both), |_| Err(NotConnected.into())).unwrap());
    for side in [Shutdown::Both, Shutdown::Write, Shutdown::Read] {
        let how = if side == Shutdown::Read {
            side
        } else {
            Shutdown::Both
        };
        let result = interrupt(Some(how), |at| {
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
    pub fn wake(&self, force: bool) -> io::Result<bool> {
        interrupt(self.security().wake(force), |how| self.shutdown(how))
    }
    /// Best effort when the connection has already ended.
    #[cfg(feature = "web")]
    pub fn end(&self) {
        let _ended = self.wake(true);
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
            #[cfg(unix)]
            Self::Unix(socket) => {
                straumr_base::time::Timeout::After(straumr_host::socket::room_step(&**socket))
            }
        }
    }
    #[cfg(feature = "web")]
    pub(crate) fn wait_for_room(&self, limit: Duration) -> io::Result<bool> {
        self.wait(PollFlags::OUT, limit)
    }
    /// See [`wait`](straumr_host::socket::wait), also for how early it can come back.
    #[cfg(any(feature = "tls", feature = "web"))]
    pub(crate) fn wait(&self, flags: PollFlags, limit: Duration) -> io::Result<bool> {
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
            Self::Tcp(socket, _) => tcp.apply_write(&socket2::SockRef::from(&**socket), timeout),
            #[cfg(unix)]
            Self::Unix(_) => Ok(()),
        }
    }
    pub(super) fn setup(
        &self,
        tcp: crate::TcpOptions,
        write_timeout: straumr_base::time::Timeout,
    ) -> io::Result<()> {
        each!(self, s => s.set_nonblocking(true))?;
        match self {
            Self::Tcp(socket, _) => tcp.apply(&socket2::SockRef::from(&**socket), write_timeout),
            #[cfg(unix)]
            Self::Unix(_) => Ok(()),
        }
    }
}

impl crate::admission::AcceptedSocket for Endpoint {
    fn no_linger(&self) -> io::Result<()> {
        match self {
            Self::Tcp(socket, _) => straumr_host::socket::no_linger(&**socket),
            #[cfg(unix)]
            Self::Unix(_) => Ok(()),
        }
    }
}

impl Stream for &Endpoint {
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        _: straumr_base::time::Remaining,
    ) -> io::Result<usize> {
        each!(self, s => read(s, buf, wait))
    }
    fn write_within(
        &mut self,
        data: &[u8],
        left: straumr_base::time::Remaining,
    ) -> io::Result<usize> {
        each!(self, s => write(s, data, left.capped(straumr_base::time::MAX_WAIT)))
    }
    fn flush_within(&mut self, _: straumr_base::time::Remaining) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: straumr_base::time::Remaining) -> io::Result<()> {
        crate::goodbye::WriteEnd::send(|| self.shutdown(Shutdown::Write))
    }
    fn has_left(&self) -> bool {
        Endpoint::has_left(self)
    }
    fn steps(&self) -> bool {
        true
    }
}

pub(crate) enum Source {
    Tcp(TcpListener, Security),
    #[cfg(unix)]
    #[cfg_attr(
        not(feature = "web"),
        expect(dead_code, reason = "only web listeners bind Unix sockets")
    )]
    Unix(UnixListener),
}

impl Source {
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
    /// What there is to tell of it, as this listener.
    pub(super) fn listens_on(&self, listener: crate::ListenerId) -> ListensOn {
        let (transport, security) = match self {
            Self::Tcp(socket, security) => {
                (ListenerTransport::tcp(socket.local_addr()), security.told())
            }
            #[cfg(unix)]
            Self::Unix(_) => (ListenerTransport::Unix, crate::Security::Plain),
        };
        ListensOn {
            listener,
            transport,
            security,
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

/// Wakes a thread that waits in a poll of the system's. It stays rung until it is drained, which
/// one thread at a time may do. Linux has a counter for that. Elsewhere it is a pair of
/// connected sockets, of which the bytes stay in the first: a private one over TCP on Windows, which
/// has no other, and on the other systems one that depends on no loopback interface. A
/// datagram queue would not do. If it is full, macOS says that with the same error as a want of memory.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) struct Bell(pub(crate) rustix::fd::OwnedFd, AtomicBool);
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
pub(crate) struct Bell(pub(crate) UnixStream, AtomicBool, UnixStream);
#[cfg(windows)]
pub(crate) struct Bell(pub(crate) TcpStream, AtomicBool, TcpStream);

impl Bell {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn new() -> io::Result<Self> {
        use rustix::event::{EventfdFlags, eventfd};
        let counter = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .map_err(|error| WakeError::wrap("open eventfd", error.into()))?;
        Ok(Self(counter, AtomicBool::new(false)))
    }

    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    pub(crate) fn new() -> io::Result<Self> {
        let (read, write) =
            UnixStream::pair().map_err(|e| WakeError::wrap("open Unix wake sockets", e))?;
        read.set_nonblocking(true)
            .map_err(|e| WakeError::wrap("configure Unix wake reader", e))?;
        write
            .set_nonblocking(true)
            .map_err(|e| WakeError::wrap("configure Unix wake writer", e))?;
        Ok(Self(read, AtomicBool::new(false), write))
    }

    #[cfg(windows)]
    pub(crate) fn new() -> io::Result<Self> {
        let (read, write) = wake_pair().map_err(|error| {
            if error
                .get_ref()
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<WakeError>)
            {
                error
            } else {
                WakeError::wrap("create TCP wake sockets on loopback", error)
            }
        })?;
        Ok(Self(read, AtomicBool::new(false), write))
    }

    /// A clock may keep it for longer than the bell is there.
    pub(crate) fn waker(self: &Arc<Self>) -> Waker {
        Waker::from(Arc::new(Rings(Arc::downgrade(self))))
    }

    /// This waits for nothing: it is done for one after the other, and under locks. The mark
    /// orders what was done before this ahead of what the thread sees behind a
    /// [`drain`](Self::drain), and spares nobody the write: whoever set it may not have come to
    /// his own yet.
    pub(crate) fn ring(&self) {
        self.1.swap(true, Ordering::AcqRel);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        // It can only be full.
        send_wakeup(
            || Ok(rustix::io::write(&self.0, &1_u64.to_ne_bytes())?),
            || {},
        );
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        send_wakeup(
            || io::Write::write(&mut &self.2, &[0]),
            // The thread finds the end of its input, and that this rings no more.
            || drop(self.2.shutdown(Shutdown::Both)),
        );
    }

    /// Whoever looks at something behind this is woken by a ring from here on. False if the bell
    /// is broken: it could be rung for good, or never again.
    #[must_use]
    pub(crate) fn drain(&self) -> bool {
        self.try_drain().is_ok()
    }

    pub(super) fn try_drain(&self) -> io::Result<()> {
        let mut buf = [0; crate::tuning::WAKE_READ];
        let mut sound = Ok(());
        for _ in 0..crate::tuning::WAKE_READS {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let event = rustix::io::read(&self.0, &mut buf).map_err(io::Error::from);
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let event = io::Read::read(&mut &self.0, &mut buf);
            match event {
                // The counter begins again with one read. Of a pair there may be more.
                Ok(n) if n > 0 && cfg!(any(target_os = "linux", target_os = "android")) => break,
                Ok(n) if n > 0 => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Ok(_) => {
                    sound = Err(io::ErrorKind::UnexpectedEof.into());
                    break;
                }
                Err(error) => {
                    sound = Err(error);
                    break;
                }
            }
        }
        self.1.swap(false, Ordering::AcqRel);
        sound
    }
}

struct Rings(Weak<Bell>);
impl Wake for Rings {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(bell) = self.0.upgrade() {
            bell.ring();
        }
    }
}

/// A full wake socket is already readable. An interrupted send may have queued nothing, leaving a
/// poll with no deadline asleep. So may one that fails for want of memory, and nobody rings
/// again for the same thing, so whoever waits is to hear that the bell is `broken`.
fn send_wakeup(mut send: impl FnMut() -> io::Result<usize>, broken: impl FnOnce()) {
    loop {
        match send() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() != io::ErrorKind::WouldBlock => return broken(),
            _ => return,
        }
    }
}

#[cfg(test)]
#[test]
fn web_driver_interrupted_wakeup_is_retried_until_sent_or_full() {
    for (last, breaks) in [
        (Ok(1), false),
        (Err(io::ErrorKind::WouldBlock.into()), false),
        (Err(io::ErrorKind::OutOfMemory.into()), true),
    ] {
        let mut attempts = [Err(io::ErrorKind::Interrupted.into()), last].into_iter();
        let mut broken = false;
        send_wakeup(|| attempts.next().expect("one retry"), || broken = true);
        assert_eq!((attempts.len(), broken), (0, breaks));
    }
}

/// Behind a drain it is silent, however often it was rung, and its waker does not keep it.
#[cfg(test)]
#[test]
fn a_bell_is_rung_until_it_is_drained() {
    let bell = Arc::new(Bell::new().unwrap());
    let rung = |limit| {
        let mut fds = [PollFd::new(&bell.0, PollFlags::IN)];
        rustix::event::poll(&mut fds, Some(&timespec(limit))).unwrap() == 1
    };
    let waker = bell.waker();
    for _ in 0..2 {
        assert!(!rung(Duration::ZERO));
        waker.wake_by_ref();
        // Over TCP the second can come behind the drain.
        if !cfg!(windows) {
            bell.ring();
        }
        assert!(rung(straumr_test_support::patience()));
        assert!(bell.drain() && bell.drain());
    }
    assert!(!rung(Duration::ZERO));
    let gone = Arc::downgrade(&bell);
    drop(bell);
    assert!(gone.upgrade().is_none());
    waker.wake();
}

/// Failure to open the poller's wake mechanism. The final system error
/// is the source. If both loopback families failed, the first is retained too.
pub struct WakeError {
    operation: &'static str,
    pub(crate) error: io::Error,
    ipv4: Option<io::Error>,
}
impl std::fmt::Debug for WakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct(self.operation)
            .field("source", &straumr_base::Shown::new(&self.error))
            .finish()
    }
}
impl WakeError {
    pub fn operation(&self) -> &'static str {
        self.operation
    }
    pub fn ipv4_error(&self) -> Option<&io::Error> {
        self.ipv4.as_ref()
    }
    pub(crate) fn wrap(operation: &'static str, error: io::Error) -> io::Error {
        io::Error::new(
            error.kind(),
            Self {
                operation,
                error,
                ipv4: None,
            },
        )
    }
}
impl std::fmt::Display for WakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "could not {} for the server poller", self.operation)
    }
}
impl std::error::Error for WakeError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
impl straumr_base::QuotesNobody for WakeError {}

#[cfg(any(windows, test))]
fn wake_listener<T>(mut bind: impl FnMut(std::net::SocketAddr) -> io::Result<T>) -> io::Result<T> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    bind((Ipv4Addr::LOCALHOST, 0).into()).or_else(|ipv4| {
        bind((Ipv6Addr::LOCALHOST, 0).into()).map_err(|error| {
            io::Error::new(
                error.kind(),
                WakeError {
                    operation: "bind TCP wake sockets on IPv4 and IPv6 loopback",
                    error,
                    ipv4: Some(ipv4),
                },
            )
        })
    })
}

#[test]
fn wake_socket_error_names_the_operation_and_keeps_the_system_error() {
    let error = wake_listener::<()>(|addr| {
        Err(io::Error::from_raw_os_error(if addr.is_ipv4() {
            10048
        } else {
            10049
        }))
    })
    .unwrap_err();
    let payload = error
        .get_ref()
        .unwrap()
        .downcast_ref::<WakeError>()
        .unwrap();
    assert_eq!(payload.ipv4_error().unwrap().raw_os_error(), Some(10048));
    assert!(error.to_string().contains("IPv4 and IPv6"));
    assert_eq!(error.kind(), io::Error::from_raw_os_error(10049).kind());
    let source = error.get_ref().unwrap().source().unwrap();
    assert_eq!(
        source.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(10049)
    );
}

#[cfg(any(windows, test))]
fn wake_setup<T>(
    now: impl Fn() -> straumr_base::time::Reading,
    connect: impl FnOnce(Duration) -> io::Result<T>,
    wait: impl FnOnce(Duration) -> io::Result<bool>,
) -> crate::time::Transfer<T> {
    use crate::time::{Budget, Deadline, Halt, left};
    let end = Deadline::after(now(), crate::tuning::WAKE_SETUP);
    let remaining =
        || left(end, now(), Budget::WakeSetup).map(|t| t.capped(straumr_base::time::MAX_WAIT));
    let writer = connect(remaining()?)?;
    if !wait(remaining()?)? {
        return Err(Halt::Budget(Budget::WakeSetup));
    }
    Ok(writer)
}

/// A pair of pollable wake sockets for Winsock. Only the private writer can
/// enqueue bytes, and the stream retains them until the poller drains them. A handler can make one
/// while it waits, so nothing in here takes long.
#[cfg(windows)]
fn wake_pair() -> io::Result<(std::net::TcpStream, std::net::TcpStream)> {
    use std::net::{TcpListener, TcpStream};

    let listener = wake_listener(TcpListener::bind)?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let writer = wake_setup(
        // real-time: local setup uses one system deadline across both waits.
        straumr_base::time::Reading::system,
        |left| TcpStream::connect_timeout(&address, left),
        |left| {
            let mut fds = [PollFd::new(&listener, PollFlags::IN)];
            // real-time: both ends are in here.
            Ok(rustix::event::poll(&mut fds, Some(&timespec(left)))? != 0)
        },
    )
    .map_err(crate::time::Halt::into_error)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        time::Instant,
    };

    #[test]
    fn waiting_for_accept_uses_only_the_remainder() {
        let now = std::cell::Cell::new(straumr_base::time::Reading::system());
        let budget = crate::tuning::WAKE_SETUP;
        wake_setup(
            || now.get(),
            |left| {
                assert_eq!(left, budget);
                now.set(now.get() + budget / 2);
                Ok(())
            },
            |left| {
                assert_eq!(left, budget / 2);
                Ok(true)
            },
        )
        .unwrap();
        let result = wake_setup(
            || now.get(),
            |left| {
                now.set(now.get() + left);
                Ok(())
            },
            |_| panic!("budget already spent"),
        );
        assert!(matches!(
            result,
            Err(crate::time::Halt::Budget(crate::time::Budget::WakeSetup))
        ));
    }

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
                left,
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
                straumr_base::time::Remaining::Unlimited,
            )
            .unwrap();
        assert_eq!(&buf[..n], b"in");

        let block = vec![7; 1 << 16];
        let mut sent = 0;
        let error = loop {
            match socket.write_within(&block, straumr_base::time::Remaining::For(short)) {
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
            crate::time::attempt(socket.write_within(&block, left))
        })
        .unwrap();
        socket
            .finish_writing(straumr_base::time::Remaining::Unlimited)
            .unwrap();
        let got = reader.join().unwrap();
        assert!(got.len() == sent && got.iter().all(|b| *b == 7));
    }

    /// Whoever keeps the socket full has left something, also right behind a write that went well.
    #[test]
    fn a_socket_tells_when_all_of_it_has_left() {
        let (mut peer, mut socket) = pair();
        assert!(socket.has_left());
        let block = vec![7; 1 << 16];
        let mut sent = 0;
        while let Ok(n) = socket.write_within(
            &block,
            straumr_base::time::Remaining::For(Duration::from_millis(30)),
        ) {
            sent += n;
        }
        assert!(!socket.has_left());
        peer.read_exact(&mut vec![0; sent]).unwrap();
        straumr_test_support::eventually("all of it", || socket.has_left());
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
        let source = Source::Tcp(listener, Security::Plain);
        source.prepare().unwrap();
        let (socket, _) = source.accept().unwrap();
        crate::admission::AcceptedSocket::no_linger(&socket).unwrap();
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
        let limit = straumr_test_support::patience();
        // Or macOS has refused nothing, and this shows nothing there.
        let lingers = socket2::SockRef::from(socket.get_ref()).linger().unwrap();
        assert_eq!(lingers.is_some(), cfg!(target_vendor = "apple"));
        assert_eq!(
            socket
                .read_within(&mut [0], limit, straumr_base::time::Remaining::For(limit))
                .unwrap(),
            0
        );
        let tcp = crate::TcpOptions {
            keepalive: straumr_base::time::Timeout::After(limit),
            user_timeout_floor: limit,
        };
        let endpoint = Endpoint::Tcp(Arc::new(socket.0.release()), Security::Plain);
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
        let socket = Endpoint::Tcp(Arc::new(socket.0.release()), Security::Plain);
        peer.shutdown(Shutdown::Write).unwrap();
        let limit = straumr_test_support::patience();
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
            crate::time::attempt((&socket).read_within(&mut [0], left.capped(limit), left))
        };
        assert_eq!(crate::time::retry(within(), read).unwrap(), 0);
        let writer = socket.clone();
        let (full, blocked) = std::sync::mpsc::channel();
        let waiting = std::thread::spawn(move || {
            let block = [0; 1 << 16];
            // The peer's system may go on taking some of it.
            loop {
                let short = Duration::from_millis(90);
                match (&writer).write_within(&block, straumr_base::time::Remaining::For(short)) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    result => assert!(result.unwrap() > 0),
                }
            }
            full.send(()).unwrap();
            let left = within();
            loop {
                let write = |left| crate::time::attempt((&writer).write_within(&block, left));
                if let Err(error) = crate::time::retry(&left, write) {
                    return error;
                }
            }
        });
        blocked
            .recv_timeout(straumr_test_support::patience())
            .unwrap();
        // It waits at the socket by then, and ends the same if not.
        // real-time: nothing tells when it does.
        std::thread::sleep(Duration::from_millis(50));
        assert!(socket.wake(true).unwrap());
        let error = waiting.join().unwrap();
        assert!(!matches!(error, crate::time::Halt::Budget(_)), "{error:?}");
        assert!(
            (&socket)
                .write_within(b"x", straumr_base::time::Remaining::For(Duration::ZERO))
                .is_err()
        );
        // Whoever comes second finds it done.
        assert!(socket.wake(true).unwrap());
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
            let (near, far) = UnixStream::pair().unwrap();
            let clone = near.try_clone().unwrap();
            let mut socket = Socket::new(near).unwrap();
            let full = loop {
                if let Err(error) = socket.write_within(
                    &[0; 1 << 16],
                    straumr_base::time::Remaining::For(Duration::ZERO),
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
                    let write =
                        |left| crate::time::attempt(socket.write_within(&[0; 1 << 16], left));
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
                        left,
                    ))
                },
            )
        });
        // real-time: as in the tests above.
        std::thread::sleep(Duration::from_millis(20));
        handle.shutdown(Shutdown::Both).unwrap();
        assert_eq!(waiting.join().unwrap().unwrap(), 0);
    }
}
