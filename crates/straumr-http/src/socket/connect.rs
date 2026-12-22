//! One TCP connect for both reactors, with every failure classified by the
//! step it came from.
use super::{Driver, Socket};
use std::{fmt, io, net::SocketAddr, sync::Arc, time::Duration};

/// Why a lookup or a dial gave no connection, by whose failure it was. A
/// caller that chooses between routes needs the difference: only a peer or a
/// path that cannot be reached is a reason to try another one.
#[non_exhaustive]
pub enum DialError {
    /// This side failed: a socket could not be made or set up, a local policy
    /// forbade the connection, or a resource ran out.
    Local(io::Error),
    /// No address can be used from this host, such as an IPv6 address on a
    /// host without IPv6, or the network is down. It says nothing about the
    /// peer. An exhausted range
    /// of local ports is reported by the OS in the same way.
    NoRoute(io::Error),
    /// The name did not resolve, or the peer or the path to it failed. The
    /// standard library reports a resolver that ran out of memory or could not
    /// answer for now as any other failed lookup, so those are here too.
    Unreachable(io::Error),
    /// The system gave up waiting for an answer, from an address or from the
    /// resolver. Whether there is anybody is not known, where a refusal says
    /// that nobody listens. A host on the same network that is not there is
    /// `Unreachable`, because the system says so.
    Silent(io::Error),
    /// The time ran out before every address was tried, and no try that had
    /// begun gave a connection. It says nothing about those that were left.
    Expired,
}

impl DialError {
    /// Classify what `connect` or `SO_ERROR` reported.
    fn connecting(e: io::Error) -> Self {
        match e.kind() {
            _ if exhausted(&e) => Self::Local(e),
            io::ErrorKind::TimedOut => Self::Silent(e),
            // A firewall or a security policy on this host.
            io::ErrorKind::PermissionDenied => Self::Local(e),
            io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown => Self::NoRoute(e),
            _ => Self::Unreachable(e),
        }
    }

    /// Classify what the OS resolver reported.
    pub(super) fn lookup(e: io::Error) -> Self {
        if exhausted(&e) {
            Self::Local(e)
        } else if e.kind() == io::ErrorKind::TimedOut {
            Self::Silent(e)
        } else {
            Self::Unreachable(e)
        }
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

    fn io(&self) -> Option<&io::Error> {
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
        match self.io() {
            Some(e) => e.fmt(f),
            None => f.write_str("no time was left to try every address"),
        }
    }
}
impl std::error::Error for DialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.io()?.source()
    }
}
impl From<DialError> for io::Error {
    fn from(e: DialError) -> Self {
        match e {
            DialError::Local(e)
            | DialError::NoRoute(e)
            | DialError::Unreachable(e)
            | DialError::Silent(e) => e,
            DialError::Expired => Self::new(io::ErrorKind::TimedOut, e),
        }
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
        Ok(Some(e)) => return Ok(Err(DialError::connecting(e))),
        Ok(None) => {}
    }
    match socket.peer_addr() {
        Ok(_) => Ok(Ok(())),
        Err(e) if e.kind() == io::ErrorKind::NotConnected || pending(&e) => {
            Err(io::ErrorKind::WouldBlock.into())
        }
        Err(e) => Ok(Err(DialError::connecting(e))),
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

pub(super) async fn connect(
    addr: SocketAddr,
    reactor: Driver,
    keepalive: Option<Duration>,
) -> Result<Socket, DialError> {
    let socket = prepare(addr, keepalive)?;
    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if pending(&e) => {}
        Err(e) => return Err(DialError::connecting(e)),
    }
    let stream = std::net::TcpStream::from(socket);
    // The reactor's own failures (registering, waiting) are this side's.
    Ok(match reactor {
        #[cfg(feature = "blocking")]
        Driver::Blocking => {
            let s = async_io::Async::new_nonblocking(stream).map_err(DialError::Local)?;
            // `write_with` asks first and waits after. Tokio's `async_io`
            // waits first by itself.
            s.writable().await.map_err(DialError::Local)?;
            s.write_with(|s| settled(&s.into()))
                .await
                .map_err(DialError::Local)??;
            Socket::AsyncIo(s.into())
        }
        #[cfg(feature = "tokio")]
        Driver::Tokio => {
            use tokio_util::compat::TokioAsyncReadCompatExt;
            let s = tokio::net::TcpStream::from_std(stream).map_err(DialError::Local)?;
            s.async_io(tokio::io::Interest::WRITABLE, || settled(&(&s).into()))
                .await
                .map_err(DialError::Local)??;
            Socket::Tokio(s.compat())
        }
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
            (OutOfMemory, "local"),
        ] {
            assert_eq!(
                class(DialError::connecting(kind.into())),
                expected,
                "{kind}"
            );
        }
        for code in os::EXHAUSTED {
            let e = || io::Error::from_raw_os_error(code);
            assert_eq!(class(DialError::connecting(e())), "local", "{}", e());
            assert_eq!(class(DialError::lookup(e())), "local", "{}", e());
        }
        assert_eq!(
            class(DialError::lookup(io::Error::other("no such name"))),
            "unreachable"
        );
        assert_eq!(class(DialError::lookup(TimedOut.into())), "silent");
        // Callers that only see the I/O error can still tell.
        let told = io::Error::from(DialError::connecting(TimedOut.into()));
        assert_eq!(told.kind(), TimedOut);
    }
}
