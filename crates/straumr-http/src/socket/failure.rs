//! Shared dial failure attribution and wait observations.
use std::{fmt, io, sync::Arc};
use straumr_diagnostics::{SocketFailure, SocketOperation as Op};
use straumr_time::tcp::{exhausted, no_family};
pub(super) struct Step {
    pub(super) operation: Op,
    pub(super) cause: io::Error,
    pub(super) cleanup: Option<io::Error>,
}
impl Step {
    pub(super) fn summary(&self) -> SocketFailure {
        SocketFailure {
            operation: self.operation,
            kind: self.cause.kind(),
            cleanup: self.cleanup.as_ref().map(io::Error::kind),
        }
    }
    pub(super) fn wrap(self) -> io::Error {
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
impl std::error::Error for Step
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
pub(super) fn step(error: &io::Error) -> Option<&Step> {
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
pub(super) fn system(operation: Op, e: io::Error) -> DialError {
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
    pub(super) fn of_system(e: io::Error) -> Self {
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
