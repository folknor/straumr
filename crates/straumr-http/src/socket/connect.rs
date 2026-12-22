//! One TCP connect for both reactors, with every failure classified by the
//! step it came from.
use super::{Driver, Socket};
use crate::Cutoff;
use std::{fmt, io, net::SocketAddr, sync::Arc, time::Duration};

/// Why a lookup or a dial gave no connection, by whose failure it was. A
/// caller that chooses between routes needs the difference: only a peer or a
/// path that cannot be reached is a reason to try another one.
#[non_exhaustive]
pub enum DialError {
    /// This side failed: a socket could not be made or set up, a local policy
    /// forbade the connection, or a resource ran out. That is also said when
    /// several sockets in a row got a local port that was taken for this
    /// address.
    Local(io::Error),
    /// No address can be used from this host, such as an IPv6 address on a
    /// host without IPv6, or the network is down. It says nothing about the
    /// peer. Linux reports an exhausted range of local ports in the same way,
    /// and nothing tells the two apart.
    NoRoute(io::Error),
    /// The name did not resolve, or the peer or the path to it failed. The
    /// standard library reports a resolver that ran out of memory or could not
    /// answer for now as any other failed lookup, so those are here too.
    Unreachable(io::Error),
    /// The system gave up waiting for an answer, from an address or from the
    /// resolver, or a resolver of the caller's ran out of its own time. Whether there is anybody is not known, where a refusal says
    /// that nobody listens. A host on the same network that is not there is
    /// `Unreachable`, because the system says so.
    Silent(io::Error),
    /// The time ran out before every address was tried, and no try that had
    /// begun gave a connection. It says nothing about those that were left.
    Expired,
}

impl DialError {
    /// Classify what the system reported for a socket or a lookup.
    fn of_system(e: io::Error) -> Self {
        match e.kind() {
            _ if exhausted(&e) => Self::Local(e),
            io::ErrorKind::TimedOut => Self::Silent(e),
            // A firewall or a security policy on this host, or the local port
            // that the system chose.
            io::ErrorKind::PermissionDenied | io::ErrorKind::AddrInUse => Self::Local(e),
            io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown => Self::NoRoute(e),
            _ => Self::Unreachable(e),
        }
    }

    /// Classify what a resolver reported, that of the system or another one. An
    /// error that was made from a `DialError` gives that back. Whatever is not
    /// known to be anything else is a name that did not resolve.
    pub fn lookup(e: io::Error) -> Self {
        e.downcast().unwrap_or_else(Self::of_system)
    }

    /// How much this says when no address worked. A local failure leaves its
    /// address untried, so another address that was refused does not outweigh
    /// it. An address without a route is outweighed by anything. One that was
    /// silent outweighs one that refused: there may be somebody after all.
    /// Addresses that were never tried outweigh those that failed.
    fn weight(&self) -> u8 {
        match self {
            Self::NoRoute(_) => 0,
            Self::Unreachable(_) => 1,
            Self::Silent(_) => 2,
            Self::Expired => 3,
            Self::Local(_) => 4,
        }
    }

    /// The weightier of two failures, and the first of equals.
    pub(super) fn or(self, later: Self) -> Self {
        if later.weight() > self.weight() {
            later
        } else {
            self
        }
    }

    /// What the system or the resolver said, which is the `source()` too.
    pub fn io(&self) -> Option<&io::Error> {
        match self {
            Self::Local(e) | Self::NoRoute(e) | Self::Unreachable(e) | Self::Silent(e) => Some(e),
            Self::Expired => None,
        }
    }
}

/// An I/O error made around some other one is shown by its kind alone.
impl fmt::Debug for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, error) = match self {
            Self::Local(e) => ("Local", e),
            Self::NoRoute(e) => ("NoRoute", e),
            Self::Unreachable(e) => ("Unreachable", e),
            Self::Silent(e) => ("Silent", e),
            Self::Expired => return f.write_str("Expired"),
        };
        f.debug_tuple(name).field(&crate::SafeDebug(error)).finish()
    }
}
impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Local(_) => "a socket or a name lookup of this host failed",
            Self::NoRoute(_) => "no address can be used from this host",
            Self::Unreachable(_) => "the name did not resolve, or nobody could be reached",
            Self::Silent(_) => "the system or the resolver gave up waiting for an answer",
            Self::Expired => "no time was left to try every address",
        })
    }
}
impl std::error::Error for DialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.io().map(|e| e as _)
    }
}
/// With the kind of what the system said, and the `DialError` as the payload, so
/// that whose failure it was is not lost. [`DialError::lookup`] gets it back.
impl From<DialError> for io::Error {
    fn from(e: DialError) -> Self {
        let kind = e.io().map_or(io::ErrorKind::TimedOut, Self::kind);
        Self::new(kind, e)
    }
}

/// What a lookup or a dial is waiting on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// This side: a place in the lookup queue, or a dial that already had a
    /// local failure and is only waiting for its other addresses.
    Local,
    /// The resolver, which a worker thread is about to ask. Whether there was
    /// still time for that is for the caller to say.
    Resolver,
    /// The peer, for which the dial had found that there was still time.
    Peer {
        /// Whether every address was tried. As long as some were not, silence
        /// is not that of the peer: one of the others might have answered.
        all_tried: bool,
    },
}

/// Hears what a lookup or a dial is waiting on as that changes, so that a
/// caller whose own deadline cuts it short knows what it interrupted. The
/// default ignores it.
#[derive(Clone, Default)]
pub struct Waits(Option<Arc<dyn Fn(Wait) + Send + Sync>>);

impl Waits {
    /// `hear` can be called from the lookup worker's thread.
    pub fn new(hear: impl Fn(Wait) + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(hear)))
    }
    pub(super) fn on(&self, wait: Wait) {
        if let Some(hear) = &self.0 {
            hear(wait);
        }
    }
}
impl fmt::Debug for Waits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Waits(..)")
    }
}

/// The raw codes `io::ErrorKind` has no stable name for.
#[cfg(unix)]
mod os {
    use rustix::io::Errno;
    pub(super) const EXHAUSTED: [i32; 3] = [
        Errno::MFILE.raw_os_error(),
        Errno::NFILE.raw_os_error(),
        Errno::NOBUFS.raw_os_error(),
    ];
    pub(super) const NO_FAMILY: i32 = Errno::AFNOSUPPORT.raw_os_error();
    /// An interrupted connect goes on by itself, as one in progress does.
    pub(super) const PENDING: [i32; 2] =
        [Errno::INPROGRESS.raw_os_error(), Errno::INTR.raw_os_error()];
}
#[cfg(windows)]
mod os {
    /// `WSAEMFILE` and `WSAENOBUFS`.
    pub(super) const EXHAUSTED: [i32; 2] = [10024, 10055];
    /// `WSAEAFNOSUPPORT`.
    pub(super) const NO_FAMILY: i32 = 10047;
    /// `WSAEWOULDBLOCK`.
    pub(super) const PENDING: [i32; 1] = [10035];
}

fn exhausted(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::OutOfMemory
        || e.raw_os_error().is_some_and(|n| os::EXHAUSTED.contains(&n))
}

fn pending(e: &io::Error) -> bool {
    e.raw_os_error().is_some_and(|n| os::PENDING.contains(&n))
}

/// Whether a connect in progress has ended, asked only of a socket that the
/// reactor has reported writable. Both questions need the other. A Unix socket
/// can be reported writable with no error before it is connected, and there
/// only a peer address confirms it. Windows gives the peer address of a socket
/// that is still connecting, to an address where nobody listens too, but
/// reports a socket as writable only once the connect is over.
///
/// `WouldBlock` asks the reactor to wait for the socket again, and nothing
/// else is an outer error.
fn settled(socket: &socket2::SockRef<'_>) -> io::Result<Result<(), DialError>> {
    match socket.take_error() {
        Err(e) => return Ok(Err(DialError::Local(e))),
        Ok(Some(e)) => return Ok(Err(DialError::of_system(e))),
        Ok(None) => {}
    }
    match socket.peer_addr() {
        Ok(_) => Ok(Ok(())),
        Err(e) if e.kind() == io::ErrorKind::NotConnected || pending(&e) => {
            Err(io::ErrorKind::WouldBlock.into())
        }
        Err(e) => Ok(Err(DialError::of_system(e))),
    }
}

/// The options are set before the connect: with no peer yet, a failure to set
/// one can only be this side's. A keepalive the system does not take is such a
/// failure and not adjusted, except that `Duration::MAX` is off as everywhere.
fn prepare(addr: SocketAddr, keepalive: Option<Duration>) -> Result<socket2::Socket, DialError> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(|e| {
        if e.raw_os_error() == Some(os::NO_FAMILY) {
            DialError::NoRoute(e)
        } else {
            DialError::Local(e)
        }
    })?;
    let tune = || {
        socket.set_nonblocking(true)?;
        socket.set_tcp_nodelay(true)?;
        if let Some(time) = keepalive.and_then(straumr_time::limit) {
            let keepalive = socket2::TcpKeepalive::new().with_time(time);
            // Windows takes the time and the interval between probes together,
            // and socket2 gives zero for one that is not named. Without a pause
            // between the probes a distant peer's answer to the first can come
            // too late to save the connection. One second is the system's
            // default. Unix keeps its own.
            #[cfg(windows)]
            let keepalive = keepalive.with_interval(Duration::from_secs(1));
            socket.set_tcp_keepalive(&keepalive)?;
        }
        Ok(())
    };
    tune().map_err(DialError::Local)?;
    Ok(socket)
}

/// How many sockets are tried for one address before a taken port is a failure.
const PORT_TRIES: usize = 3;

/// Begin a connect. The system chooses the local port, and macOS and Windows can
/// refuse the pair of ports and addresses that this makes, because a connection
/// in `TIME_WAIT` still has it for one. Nothing was sent then, and another
/// socket gets another port, so that is worth trying, if there is time. What
/// becomes of the last socket is all that counts.
fn begin<S>(
    cutoff: &Cutoff,
    mut prepare: impl FnMut() -> Result<S, DialError>,
    connect: impl Fn(&S) -> io::Result<()>,
) -> Result<S, DialError> {
    let mut left = PORT_TRIES;
    loop {
        let socket = prepare()?;
        left -= 1;
        match connect(&socket) {
            Ok(()) => return Ok(socket),
            Err(e) if pending(&e) => return Ok(socket),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && left > 0 && !cutoff.expired() => {}
            Err(e) => return Err(DialError::of_system(e)),
        }
    }
}

/// Wait for a connect in progress. The reactor's own failures (registering,
/// waiting) are this side's.
#[cfg(feature = "blocking")]
macro_rules! on_async_io {
    ($stream:expr) => {{
        let s = async_io::Async::new_nonblocking($stream).map_err(DialError::Local)?;
        // `write_with` asks first and waits after. Tokio's `async_io` waits
        // first by itself.
        s.writable().await.map_err(DialError::Local)?;
        s.write_with(|s| settled(&s.into()))
            .await
            .map_err(DialError::Local)??;
        s
    }};
}
#[cfg(feature = "tokio")]
macro_rules! on_tokio {
    ($stream:expr, $type:ty) => {{
        let s = <$type>::from_std($stream).map_err(DialError::Local)?;
        s.async_io(tokio::io::Interest::WRITABLE, || settled(&(&s).into()))
            .await
            .map_err(DialError::Local)??;
        tokio_util::compat::TokioAsyncReadCompatExt::compat(s)
    }};
}

pub(super) async fn connect(
    addr: SocketAddr,
    reactor: Driver,
    keepalive: Option<Duration>,
    cutoff: Cutoff,
) -> Result<Socket, DialError> {
    let to = addr.into();
    let socket = begin(&cutoff, || prepare(addr, keepalive), |s| s.connect(&to))?;
    let stream = std::net::TcpStream::from(socket);
    Ok(match reactor {
        #[cfg(feature = "blocking")]
        Driver::Blocking => Socket::AsyncIo(on_async_io!(stream).into()),
        #[cfg(feature = "tokio")]
        Driver::Tokio => Socket::Tokio(on_tokio!(stream, tokio::net::TcpStream)),
    })
}

/// The address of a Unix socket, or `None` for a path that cannot be one: empty,
/// too long, or with a zero byte. Linux names sockets outside the file system by
/// a zero byte in front.
#[cfg(all(unix, feature = "high-level-client"))]
pub(crate) fn unix_address(path: &std::path::Path) -> Option<socket2::SockAddr> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let outside =
        cfg!(any(target_os = "linux", target_os = "android")) && bytes.first() == Some(&0);
    if bytes.is_empty() || !outside && bytes.contains(&0) {
        return None;
    }
    socket2::SockAddr::unix(path).ok()
}

/// As for TCP. A listener whose queue is full makes Linux say `WouldBlock` at
/// once, which is the peer's failure and nothing to wait for.
#[cfg(all(unix, feature = "high-level-client"))]
pub(crate) async fn connect_unix(
    to: &socket2::SockAddr,
    reactor: Driver,
) -> Result<Box<dyn crate::Duplex>, DialError> {
    let prepare = || {
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    };
    let socket = prepare().map_err(DialError::Local)?;
    match socket.connect(to) {
        Err(e) if !pending(&e) => return Err(DialError::of_system(e)),
        _ => {}
    }
    let stream = std::os::unix::net::UnixStream::from(socket);
    Ok(match reactor {
        #[cfg(feature = "blocking")]
        Driver::Blocking => Box::new(async_net::unix::UnixStream::from(on_async_io!(stream))),
        #[cfg(feature = "tokio")]
        Driver::Tokio => Box::new(on_tokio!(stream, tokio::net::UnixStream)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_keepalive_of_the_maximum_is_off() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        for (keepalive, on) in [
            (None, false),
            (Some(Duration::MAX), false),
            (Some(Duration::from_secs(60)), true),
        ] {
            let socket = prepare(addr, keepalive).unwrap();
            assert_eq!(socket.keepalive().unwrap(), on, "{keepalive:?}");
        }
    }

    #[test]
    fn failures_are_classified_by_whose_they_are() {
        use io::ErrorKind::*;
        let class = |e: DialError| match e {
            DialError::Local(_) => "local",
            DialError::NoRoute(_) => "no route",
            DialError::Unreachable(_) => "unreachable",
            DialError::Silent(_) => "silent",
            DialError::Expired => "expired",
        };
        for (kind, expected) in [
            (ConnectionRefused, "unreachable"),
            (HostUnreachable, "unreachable"),
            (TimedOut, "silent"),
            (AddrNotAvailable, "no route"),
            (NetworkUnreachable, "no route"),
            (NetworkDown, "no route"),
            (PermissionDenied, "local"),
            (AddrInUse, "local"),
            (OutOfMemory, "local"),
        ] {
            assert_eq!(class(DialError::of_system(kind.into())), expected, "{kind}");
        }
        for code in os::EXHAUSTED {
            let e = || io::Error::from_raw_os_error(code);
            assert_eq!(class(DialError::of_system(e())), "local", "{}", e());
            assert_eq!(class(DialError::lookup(e())), "local", "{}", e());
        }
        assert_eq!(
            class(DialError::lookup(io::Error::other("no such name"))),
            "unreachable"
        );
        for (kind, expected) in [
            (TimedOut, "silent"),
            (PermissionDenied, "local"),
            (NetworkDown, "no route"),
            (AddrNotAvailable, "no route"),
            (AddrInUse, "local"),
            (NotFound, "unreachable"),
        ] {
            assert_eq!(class(DialError::lookup(kind.into())), expected, "{kind}");
        }
        // Callers that only see the I/O error can still tell.
        let told = io::Error::from(DialError::of_system(TimedOut.into()));
        assert_eq!(told.kind(), TimedOut);
        let local = io::Error::from(DialError::Local(NotFound.into()));
        assert_eq!(local.kind(), NotFound);
        assert_eq!(class(DialError::lookup(local)), "local");
    }

    /// Each says something of its own, and what the system said comes after it.
    #[test]
    fn the_cause_is_the_source() {
        use std::error::Error as _;
        let io = || io::Error::from(io::ErrorKind::ConnectionRefused);
        for error in [
            DialError::Local(io()),
            DialError::NoRoute(io()),
            DialError::Unreachable(io()),
            DialError::Silent(io()),
        ] {
            assert!(!error.to_string().contains(&io().to_string()), "{error}");
            let source = error.source().unwrap().downcast_ref::<io::Error>();
            assert_eq!(source.unwrap().kind(), io::ErrorKind::ConnectionRefused);
        }
        assert!(DialError::Expired.source().is_none());
    }

    /// A port that is taken is this host's trouble, and another socket has
    /// another. What the last socket meets is what is told.
    #[test]
    fn a_taken_port_is_tried_again_with_another_socket() {
        use io::ErrorKind::{AddrInUse, AddrNotAvailable, ConnectionRefused};
        use std::cell::Cell;
        struct Still(std::time::Instant);
        impl crate::Clock for Still {
            fn now(&self) -> std::time::Instant {
                self.0
            }
            fn sleep_until(&self, _: std::time::Instant) -> crate::Sleep {
                Box::pin(std::future::pending())
            }
        }
        let clock: Arc<dyn crate::Clock> = Arc::new(Still(std::time::Instant::now()));
        let long = Cutoff::after(Arc::clone(&clock), Duration::from_secs(60));
        let over = Cutoff::after(clock, Duration::ZERO);
        let taken = Some(AddrInUse);
        for (cutoff, steps, sockets, expected) in [
            (&long, &[taken, None][..], 2, "ok"),
            (&long, &[taken, taken, None], 3, "ok"),
            (&long, &[taken, taken, taken, None], 3, "local"),
            (&long, &[taken, Some(ConnectionRefused)], 2, "unreachable"),
            (&long, &[Some(AddrNotAvailable), None], 1, "no route"),
            (&over, &[taken, None], 1, "local"),
        ] {
            // How many there are, and how many at once.
            let (made, open) = (Cell::new(0), Cell::new(0));
            struct Counted<'a>(&'a Cell<usize>, usize);
            impl Drop for Counted<'_> {
                fn drop(&mut self) {
                    self.0.set(self.0.get() - 1);
                }
            }
            let prepare = || {
                assert_eq!(open.replace(1), 0, "the one before is still open");
                made.set(made.get() + 1);
                Ok(Counted(&open, made.get() - 1))
            };
            let result = begin(cutoff, prepare, |socket| match steps[socket.1] {
                Some(kind) => Err(kind.into()),
                None => Ok(()),
            });
            let got = match result {
                Ok(_) => "ok",
                Err(DialError::Local(_)) => "local",
                Err(DialError::Unreachable(_)) => "unreachable",
                Err(DialError::NoRoute(_)) => "no route",
                Err(e) => panic!("{e:?}"),
            };
            assert_eq!((got, made.get()), (expected, sockets), "{steps:?}");
        }
    }

    #[cfg(all(unix, feature = "high-level-client"))]
    #[test]
    fn a_path_that_names_no_socket_is_no_address() {
        let long = "x".repeat(200);
        for path in ["", "a\0b", long.as_str()] {
            assert!(unix_address(path.as_ref()).is_none(), "{path:?}");
        }
        assert!(unix_address("a.sock".as_ref()).is_some());
        let outside = cfg!(any(target_os = "linux", target_os = "android"));
        assert_eq!(unix_address("\0a\0b".as_ref()).is_some(), outside);
    }
}
