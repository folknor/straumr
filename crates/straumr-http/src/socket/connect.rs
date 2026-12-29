//! One TCP connect for both reactors, with every failure classified by the
//! step it came from.
use super::{Driver, Socket};
use crate::Cutoff;
use std::{fmt, io, net::SocketAddr, sync::Arc, time::Duration};
use straumr_time::tcp::{Keepalive, exhausted, no_family};
#[cfg(feature = "tokio")]
use tokio_util::compat::TokioAsyncReadCompatExt;

use straumr_diagnostics::{SocketFailure, SocketOperation as Op};

struct Step {
    operation: Op,
    cause: io::Error,
    cleanup: Option<io::Error>,
}
impl Step {
    fn summary(&self) -> SocketFailure {
        SocketFailure {
            operation: self.operation,
            kind: self.cause.kind(),
            cleanup: self.cleanup.as_ref().map(io::Error::kind),
        }
    }
    fn wrap(self) -> io::Error {
        io::Error::new(self.cause.kind(), self)
    }
}
impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.summary().fmt(f)
    }
}
impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "socket operation {:?} failed", self.operation)?;
        if let Some(error) = &self.cleanup {
            write!(f, ", abortive close also failed ({:?})", error.kind())?;
        }
        Ok(())
    }
}
impl std::error::Error for Step {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
fn step(error: &io::Error) -> Option<&Step> {
    error.get_ref()?.downcast_ref()
}
pub(super) fn local(operation: Op) -> impl FnOnce(io::Error) -> DialError {
    move |cause| {
        DialError::Local(
            Step {
                operation,
                cause,
                cleanup: None,
            }
            .wrap(),
        )
    }
}
fn system(operation: Op, e: io::Error) -> DialError {
    match DialError::of_system(e) {
        DialError::Local(e) => local(operation)(e),
        other => other,
    }
}

/// Why a lookup or a dial gave no connection, by whose failure it was. A
/// caller that chooses between routes needs the difference: only a peer or a
/// path that cannot be reached is a reason to try another one.
#[non_exhaustive]
pub enum DialError {
    /// This side failed: a socket could not be made or set up, a local policy
    /// forbade the connection, or a resource ran out. That is also said when
    /// several sockets in a row got a local port that was taken for this
    /// address, or connected to themselves. A name lookup that failed while this
    /// host was seen to be out of descriptors or memory is here too, whatever the
    /// resolver said of the name.
    Local(io::Error),
    /// No address can be used from this host, such as an IPv6 address on a
    /// host without IPv6, or the network is down. It says nothing about the
    /// peer. Linux reports an exhausted range of local ports in the same way,
    /// and nothing tells the two apart.
    NoRoute(io::Error),
    /// The name did not resolve, or the peer or the path to it failed. On Unix the
    /// standard library reports a resolver that could not answer for now as any
    /// other failed lookup, so that is here too, and so is a shortage on this host
    /// that the C library left no trace of.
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
    /// The same in the words of the diagnostics.
    #[doc(hidden)]
    pub fn diagnostic(&self) -> straumr_diagnostics::HttpFailure {
        use straumr_diagnostics::HttpFailure as Failure;
        match self {
            Self::Local(error) => self
                .socket_failure()
                .map_or(Failure::Local(Some(error.kind())), Failure::Socket),
            Self::NoRoute(error) => Failure::NoRoute(error.kind()),
            Self::Unreachable(error) => Failure::Unreachable(error.kind()),
            Self::Silent(error) => Failure::Silent(error.kind()),
            Self::Expired => Failure::Timeout,
        }
    }

    /// Classify what the system reported for a socket or a lookup.
    fn of_system(e: io::Error) -> Self {
        match e.kind() {
            _ if exhausted(&e) => Self::Local(e),
            _ if no_family(&e) => Self::NoRoute(e),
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

    /// The operation and both failure kinds, without addresses.
    pub fn socket_failure(&self) -> Option<SocketFailure> {
        step(self.io()?).map(Step::summary)
    }
    /// The failed abortive linger setting, if any.
    pub fn cleanup_error(&self) -> Option<&io::Error> {
        step(self.io()?)?.cleanup.as_ref()
    }

    /// The OS code, including a shortage observed alongside a failed lookup.
    pub fn raw_os_error(&self) -> Option<i32> {
        let error = self.io()?;
        if let Some(step) = step(error) {
            return step.cause.raw_os_error();
        }
        #[cfg(unix)]
        if let Some(pair) = error
            .get_ref()
            .and_then(|e| e.downcast_ref::<super::ResolverShortage>())
        {
            return pair.shortage.raw_os_error();
        }
        error.raw_os_error()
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
        if let Some(info) = step(error) {
            return f.debug_tuple(name).field(info).finish();
        }
        f.debug_tuple(name).field(&crate::SafeDebug(error)).finish()
    }
}
impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(info) = self.io().and_then(step) {
            return fmt::Display::fmt(info, f);
        }
        f.write_str(match self {
            Self::Local(_) => "a socket or a name lookup of this host failed",
            Self::NoRoute(_) => "no address can be used from this host",
            Self::Unreachable(_) => "the name did not resolve, or nobody could be reached",
            Self::Silent(_) => "the system or the resolver gave up waiting for an answer",
            Self::Expired => "no time was left to try every address",
        })
    }
}
impl std::error::Error for DialError
where
    Self: Send + Sync + 'static,
{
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
pub enum DialWait {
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
/// caller whose own deadline cuts it short knows what it interrupted. It is no
/// account of each step: after a local failure it is not told of the peers that
/// are still tried. The default ignores it.
#[derive(Clone, Default)]
pub struct DialWaitObserver(Option<Arc<dyn Fn(DialWait) + Send + Sync>>);

impl DialWaitObserver {
    /// `hear` can be called from the lookup worker's thread.
    pub fn new(hear: impl Fn(DialWait) + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(hear)))
    }
    pub(crate) fn on(&self, wait: DialWait) {
        if let Some(hear) = &self.0 {
            hear(wait);
        }
    }
}
impl fmt::Debug for DialWaitObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DialWaitObserver(..)")
    }
}

/// The raw codes `io::ErrorKind` has no stable name for.
#[cfg(unix)]
mod os {
    use rustix::io::Errno;
    /// An interrupted connect goes on by itself, as one in progress does.
    pub(super) const PENDING: [i32; 2] =
        [Errno::INPROGRESS.raw_os_error(), Errno::INTR.raw_os_error()];
}
#[cfg(windows)]
mod os {
    /// `WSAEWOULDBLOCK`.
    pub(super) const PENDING: [i32; 1] = [10035];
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
/// else is an outer error. The address is that of the peer.
fn settled(socket: &socket2::SockRef<'_>) -> io::Result<Result<socket2::SockAddr, DialError>> {
    match socket.take_error() {
        Err(e) => return Ok(Err(local(Op::TakeError)(e))),
        Ok(Some(e)) => return Ok(Err(system(Op::Connect, e))),
        Ok(None) => {}
    }
    match socket.peer_addr() {
        Ok(peer) => Ok(Ok(peer)),
        Err(e) if e.kind() == io::ErrorKind::NotConnected || pending(&e) => {
            Err(io::ErrorKind::WouldBlock.into())
        }
        Err(e) => Ok(Err(system(Op::PeerAddress, e))),
    }
}

/// The options are set before the connect: with no peer yet, a failure to set
/// one can only be this side's.
fn prepare(addr: SocketAddr, keepalive: Keepalive) -> Result<socket2::Socket, DialError> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(|e| {
        if no_family(&e) {
            DialError::NoRoute(e)
        } else {
            local(Op::Create)(e)
        }
    })?;
    socket
        .set_nonblocking(true)
        .map_err(local(Op::Nonblocking))?;
    #[expect(clippy::disallowed_methods, reason = "there is no peer yet")]
    socket.set_tcp_nodelay(true).map_err(local(Op::NoDelay))?;
    keepalive.apply(&socket).map_err(local(Op::Keepalive))?;
    Ok(socket)
}

/// Why one socket gave no connection.
enum Fault {
    /// The local port that the system chose will not do, and another socket gets
    /// another.
    Port(io::Error),
    Final(DialError),
}
impl From<DialError> for Fault {
    fn from(e: DialError) -> Self {
        match e {
            DialError::Local(e) if e.kind() == io::ErrorKind::AddrInUse => Self::Port(e),
            e => Self::Final(e),
        }
    }
}

/// Connect with one socket after the other until the local port is no trouble, if
/// there is time. What becomes of the last socket is all that counts.
///
/// macOS and Windows can refuse the pair of ports and addresses that the port
/// makes, because a connection in `TIME_WAIT` still has it for one. And the port
/// can be the very one that is dialled on this host: see [`to_itself`].
async fn with_a_port<S, F: Future<Output = Result<S, Fault>>>(
    cutoff: &Cutoff,
    context: Option<super::AddressAttempt>,
    mut connect: impl FnMut() -> F,
) -> Result<S, DialError> {
    let mut left = super::tuning::PORT_TRIES.get();
    loop {
        left -= 1;
        match connect().await {
            Ok(socket) => return Ok(socket),
            Err(Fault::Port(e)) => {
                let retry = left > 0 && !cutoff.expired();
                if let Some(at) = context {
                    let failure = step(&e).map(Step::summary).unwrap_or(SocketFailure {
                        operation: Op::Connect,
                        kind: e.kind(),
                        cleanup: None,
                    });
                    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpPortRejected {
                        connection: at.connection,
                        race: at.race,
                        attempt: at.attempt,
                        port_attempt: super::tuning::PORT_TRIES.get() - left,
                        failure,
                        retry
                    });
                }
                if !retry {
                    return Err(DialError::Local(e));
                }
            }
            Err(Fault::Final(e)) => return Err(e),
        }
    }
}

/// Begin a connect. Nothing was sent if the port is taken.
fn begin(result: io::Result<()>) -> Result<(), Fault> {
    match result {
        Ok(()) => Ok(()),
        Err(e) if pending(&e) => Ok(()),
        Err(e) => Err(system(Op::Connect, e).into()),
    }
}

/// Whether a TCP socket is connected to itself. If nobody listens on a port of this
/// host, the system can choose that port for the socket that connects to it, and TCP
/// then takes the two ends for a simultaneous open. The client would read its own
/// request as the answer.
fn to_itself(local: &socket2::SockAddr, peer: &socket2::SockAddr) -> bool {
    let end = |a: &socket2::SockAddr| a.as_socket().map(|a| (a.ip(), a.port()));
    end(local).is_some() && end(local) == end(peer)
}

/// Check a connection that is there. One to itself is given up with a reset, so
/// that it does not keep the port from a server that comes back.
///
/// `peer` is the address that the connection was found to have. Asked again, a
/// socket whose peer has gone since could say that it has none.
fn check(socket: &socket2::SockRef<'_>, peer: &socket2::SockAddr) -> Result<(), Fault> {
    let local = socket.local_addr().map_err(local(Op::LocalAddress))?;
    if !to_itself(&local, peer) {
        return Ok(());
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "it is its own peer, and is given up either way"
    )]
    let cleanup = socket.set_linger(Some(Duration::ZERO)).err();
    Err(Fault::Port(self_connection(cleanup)))
}

fn self_connection(cleanup: Option<io::Error>) -> io::Error {
    Step {
        operation: Op::SelfConnection,
        cause: io::ErrorKind::AddrInUse.into(),
        cleanup,
    }
    .wrap()
}

/// Wait for a connect in progress. The reactor's own failures (registering,
/// waiting) are this side's.
#[cfg(feature = "blocking")]
macro_rules! on_async_io {
    ($stream:expr) => {{
        let s = async_io::Async::new_nonblocking($stream).map_err(local(Op::Register))?;
        // `write_with` asks first and waits after. Tokio's `async_io` waits
        // first by itself.
        super::reactor::rearmed(s.writable())
            .await
            .map_err(local(Op::Wait))?;
        let peer = super::reactor::rearmed(s.write_with(|s| settled(&s.into())))
            .await
            .map_err(local(Op::Wait))??;
        (s, peer)
    }};
}
#[cfg(feature = "tokio")]
macro_rules! on_tokio {
    ($stream:expr, $type:ty) => {{
        let s = straumr_time::TokioClock::register(|| <$type>::from_std($stream))
            .map_err(local(Op::Register))?;
        let peer = s
            .async_io(tokio::io::Interest::WRITABLE, || settled(&(&s).into()))
            .await
            .map_err(local(Op::Wait))??;
        (s, peer)
    }};
}
pub(super) async fn connect(
    addr: SocketAddr,
    attempt: super::AddressAttempt,
    reactor: Driver,
    keepalive: Duration,
    cutoff: Cutoff,
) -> Result<Socket, DialError> {
    with_a_port(&cutoff, Some(attempt), || async move {
        let socket = prepare(addr, Keepalive::new(keepalive))?;
        begin(socket.connect(&addr.into()))?;
        let stream = std::net::TcpStream::from(socket);
        Ok(match reactor {
            #[cfg(feature = "blocking")]
            Driver::Blocking => {
                let (s, peer) = on_async_io!(stream);
                check(&(&s).into(), &peer)?;
                Socket::AsyncIo(super::AsyncIoStream::new(s))
            }
            #[cfg(feature = "tokio")]
            Driver::Tokio => {
                let (s, peer) = on_tokio!(stream, tokio::net::TcpStream);
                check(&(&s).into(), &peer)?;
                Socket::Tokio(s.compat())
            }
        })
    })
    .await
}

/// Prepare an absolute path or a Linux/Android abstract name once.
#[cfg(all(unix, feature = "high-level-client"))]
pub(crate) fn unix_address(
    path: &std::path::Path,
) -> Result<socket2::SockAddr, crate::InvalidRequest> {
    use crate::InvalidRequest::*;
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let outside =
        cfg!(any(target_os = "linux", target_os = "android")) && bytes.first() == Some(&0);
    if bytes.is_empty() {
        return Err(EmptySocketPath);
    }
    if !outside {
        if bytes.contains(&0) {
            return Err(SocketPathNul);
        }
        if !path.is_absolute() {
            return Err(RelativeSocketPath);
        }
    }
    socket2::SockAddr::unix(path).map_err(|_| SocketPathTooLong)
}

/// As for TCP. A listener whose queue is full makes Linux say `WouldBlock` at
/// once, which is the peer's failure and nothing to wait for.
///
/// What it gives finds out if there will never be room again, which the bare sockets of both
/// runtimes do not.
#[cfg(all(unix, feature = "high-level-client"))]
pub(crate) async fn connect_unix(
    to: &socket2::SockAddr,
    reactor: Driver,
) -> Result<Box<dyn crate::Duplex>, DialError> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
        .map_err(local(Op::Create))?;
    socket
        .set_nonblocking(true)
        .map_err(local(Op::Nonblocking))?;
    match socket.connect(to) {
        Err(e) if !pending(&e) => return Err(system(Op::Connect, e)),
        _ => {}
    }
    // The direct conversion needs a feature of socket2 that this crate leaves off.
    let stream = std::os::unix::net::UnixStream::from(std::os::fd::OwnedFd::from(socket));
    Ok(match reactor {
        #[cfg(feature = "blocking")]
        Driver::Blocking => Box::new(super::AsyncIoUnixStream::from(on_async_io!(stream).0)),
        #[cfg(feature = "tokio")]
        Driver::Tokio => {
            let socket = on_tokio!(stream, tokio::net::UnixStream).0;
            Box::new(straumr_time::UnixStream::from(socket).compat())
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
            (Duration::MAX, false),
            (Duration::ZERO, true),
            (Duration::from_secs(40_000), true),
            (Duration::from_secs(60), true),
        ] {
            let socket = prepare(addr, Keepalive::new(keepalive)).unwrap();
            assert_eq!(socket.keepalive().unwrap(), on, "{keepalive:?}");
        }
    }

    #[test]
    fn local_steps_and_failed_cleanup_keep_their_causes() {
        let make = |op| local(op)(io::Error::from_raw_os_error(13));
        let a = make(Op::NoDelay);
        let b = make(Op::Keepalive);
        assert_ne!(a.diagnostic(), b.diagnostic());
        assert_ne!(a.to_string(), b.to_string());
        assert_eq!(a.raw_os_error(), Some(13));
        let rejected = DialError::Local(self_connection(Some(
            io::ErrorKind::PermissionDenied.into(),
        )));
        assert_eq!(rejected.io().unwrap().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(
            rejected.cleanup_error().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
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
        for &code in straumr_time::tcp::EXHAUSTED {
            let e = || io::Error::from_raw_os_error(code);
            assert_eq!(class(DialError::of_system(e())), "local", "{}", e());
            assert_eq!(class(DialError::lookup(e())), "local", "{}", e());
        }
        #[cfg(unix)]
        let unsupported = rustix::io::Errno::AFNOSUPPORT.raw_os_error();
        #[cfg(windows)]
        let unsupported = 10047; // WSAEAFNOSUPPORT
        let family = || io::Error::from_raw_os_error(unsupported);
        assert_eq!(class(DialError::lookup(family())), "no route");
        assert!(matches!(
            begin(Err(family())),
            Err(Fault::Final(DialError::NoRoute(_)))
        ));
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

    /// A port that will not do is this host's trouble, and another socket has
    /// another. What the last socket meets is what is told.
    #[test]
    fn a_taken_port_is_tried_again_with_another_socket() {
        use io::ErrorKind::{AddrInUse, AddrNotAvailable, ConnectionRefused};
        let clock = straumr_test_support::HandClock::new();
        let long = Cutoff::after(clock.handle(), Duration::from_secs(60));
        let over = Cutoff::after(clock.handle(), Duration::ZERO);
        let taken = Some(AddrInUse);
        let attempts = crate::socket::tuning::PORT_TRIES.get();
        let mut last = vec![taken; attempts];
        last[attempts - 1] = None;
        let exhausted = vec![taken; attempts];
        for (cutoff, steps, sockets, expected) in [
            (&long, &[taken, None][..], 2, "ok"),
            (&long, &last, attempts, "ok"),
            (&long, &exhausted, attempts, "local"),
            (&long, &[taken, Some(ConnectionRefused)], 2, "unreachable"),
            (&long, &[Some(AddrNotAvailable), None], 1, "no route"),
            (&over, &[taken, None], 1, "local"),
        ] {
            let mut made = 0;
            let result = futures_lite::future::block_on(with_a_port(cutoff, None, || {
                made += 1;
                let step = steps[made - 1];
                async move { begin(step.map_or(Ok(()), |kind| Err(kind.into()))) }
            }));
            let got = match result {
                Ok(()) => "ok",
                Err(DialError::Local(_)) => "local",
                Err(DialError::Unreachable(_)) => "unreachable",
                Err(DialError::NoRoute(_)) => "no route",
                Err(e) => panic!("{e:?}"),
            };
            assert_eq!((got, made), (expected, sockets), "{steps:?}");
        }
    }

    /// Bound to the port first, as the system does with one of its choice.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_connected_to_itself_is_no_connection() {
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let socket = prepare(any, Keepalive::new(Duration::MAX)).unwrap();
        socket.set_nonblocking(false).unwrap();
        socket.bind(&any.into()).unwrap();
        let own = socket.local_addr().unwrap();
        socket.connect(&own).unwrap();
        assert!(matches!(
            check(&(&socket).into(), &own),
            Err(Fault::Port(_))
        ));
        drop(socket);
        // The port is free at once, without `SO_REUSEADDR`.
        let server = prepare(any, Keepalive::new(Duration::MAX)).unwrap();
        server.bind(&own).unwrap();
        server.listen(1).unwrap();
        let client = prepare(any, Keepalive::new(Duration::MAX)).unwrap();
        client.set_nonblocking(false).unwrap();
        client.connect(&own).unwrap();
        assert!(check(&(&client).into(), &own).is_ok());
    }

    #[cfg(all(unix, feature = "high-level-client"))]
    #[test]
    fn a_path_that_names_no_socket_is_no_address() {
        let outside = cfg!(any(target_os = "linux", target_os = "android"));
        assert_eq!(unix_address("\0a\0b".as_ref()).is_ok(), outside);
        for len in 1..=200 {
            let name = format!("/{}", "x".repeat(len));
            assert_eq!(
                unix_address(name.as_ref()).is_ok(),
                socket2::SockAddr::unix(&name).is_ok()
            );
        }
    }
}

#[cfg(all(test, feature = "tokio", panic = "unwind"))]
#[test]
fn tokio_registration_needs_an_io_driver() {
    let register = || {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        straumr_time::TokioClock::register(|| tokio::net::UdpSocket::from_std(socket))
    };
    assert!(register().is_err());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    assert!(register().is_err());
}
