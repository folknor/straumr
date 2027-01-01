//! What wakes a thread that waits in a poll of the system's.
#[cfg(any(windows, test))]
use super::endpoint::timespec;
use rustix::event::{PollFd, PollFlags};
#[cfg(windows)]
use std::net::TcpStream;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
use std::os::unix::net::UnixStream;
#[cfg(any(windows, test))]
use std::time::Duration;
use std::{
    io,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Wake, Waker},
};

/// Wakes a thread that waits in a poll of the system's. It stays rung until it is drained, which
/// one thread at a time may do. Linux has a counter for that. Elsewhere it is a pair of
/// connected sockets, of which the bytes stay in the first: a private one over TCP on Windows, which
/// has no other, and on the other systems one that depends on no loopback interface. A
/// datagram queue would not do. If it is full, macOS says that with the same error as a want of memory.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) struct Bell(rustix::fd::OwnedFd, AtomicBool);
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
pub(crate) struct Bell(UnixStream, AtomicBool, UnixStream);
#[cfg(windows)]
pub(crate) struct Bell(TcpStream, AtomicBool, TcpStream);

impl Bell {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn new() -> io::Result<Self> {
        use rustix::event::{EventfdFlags, eventfd};
        let counter = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .map_err(|error| WakeError::wrap(WakeOperation::EventFd, error.into()))?;
        Ok(Self(counter, AtomicBool::new(false)))
    }

    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    pub(crate) fn new() -> io::Result<Self> {
        let (read, write) =
            UnixStream::pair().map_err(|e| WakeError::wrap(WakeOperation::UnixPair, e))?;
        read.set_nonblocking(true)
            .map_err(|e| WakeError::wrap(WakeOperation::UnixReader, e))?;
        write
            .set_nonblocking(true)
            .map_err(|e| WakeError::wrap(WakeOperation::UnixWriter, e))?;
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
                WakeError::wrap(WakeOperation::TcpPair, error)
            }
        })?;
        Ok(Self(read, AtomicBool::new(false), write))
    }

    /// To wait for it. It is input for as long as the bell is rung.
    pub(crate) fn poll_fd(&self) -> PollFd<'_> {
        PollFd::new(&self.0, PollFlags::IN)
    }
    /// The same for a poller that is told of its sockets once.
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
        self.0.as_fd()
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
            || drop(self.2.shutdown(std::net::Shutdown::Both)),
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
        let mut fds = [bell.poll_fd()];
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

/// Which operation failed while opening a wake descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum WakeOperation {
    EventFd,
    UnixPair,
    UnixReader,
    UnixWriter,
    TcpPair,
    TcpBind,
}
impl WakeOperation {
    fn description(self) -> &'static str {
        match self {
            Self::EventFd => "open eventfd",
            Self::UnixPair => "open Unix wake sockets",
            Self::UnixReader => "configure Unix wake reader",
            Self::UnixWriter => "configure Unix wake writer",
            Self::TcpPair => "create TCP wake sockets on loopback",
            Self::TcpBind => "bind TCP wake sockets on IPv4 and IPv6 loopback",
        }
    }
}
/// Failure to open the poller's wake mechanism. The final system error
/// is the source. If both loopback families failed, the first is retained too.
pub struct WakeError {
    operation: WakeOperation,
    pub(crate) error: io::Error,
    ipv4: Option<io::Error>,
}
impl std::fmt::Debug for WakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct(self.operation.description())
            .field("source", &straumr_base::Shown::new(&self.error))
            .finish()
    }
}
impl WakeError {
    pub fn operation(&self) -> WakeOperation {
        self.operation
    }
    pub fn ipv4_error(&self) -> Option<&io::Error> {
        self.ipv4.as_ref()
    }
    pub(crate) fn wrap(operation: WakeOperation, error: io::Error) -> io::Error {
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
        write!(
            f,
            "could not {} for the server poller",
            self.operation.description()
        )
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
                    operation: WakeOperation::TcpBind,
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
    use std::net::TcpListener;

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
