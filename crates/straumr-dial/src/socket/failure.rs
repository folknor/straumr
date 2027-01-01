//! Shared dial failure attribution and wait observations.
use super::LookupError;
use std::{fmt, io, sync::Arc};
use straumr_host::failure::{SocketError, SocketFailure, SocketOperation as Op};
use straumr_host::failure::{exhausted, no_family};
pub(super) fn local(operation: Op) -> impl FnOnce(io::Error) -> DialError {
    move |cause| DialError::Local(operation.failed(cause).into())
}
pub(super) fn system(operation: Op, e: io::Error) -> DialError {
    match DialError::of_system(e) {
        DialError::Local(e) => local(operation)(e.into_io()),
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
    Local(straumr_base::IoCause),
    /// No address can be used from this host, such as an IPv6 address on a
    /// host without IPv6, or the network is down. It says nothing about the
    /// peer. Linux reports an exhausted range of local ports in the same way,
    /// and nothing tells the two apart.
    NoRoute(straumr_base::IoCause),
    /// A negative name answer, or a failure reaching an address.
    Unreachable(straumr_base::IoCause),
    /// The resolver could not say whether the name has an address.
    UnknownName(straumr_base::IoCause),
    /// The system gave up waiting for an address that was tried.
    Silent(straumr_base::IoCause),
    /// What the caller was waiting for when its deadline passed.
    Expired(DialWait),
    /// We stopped waiting to admit a later address.
    Retired,
    Invalid(InvalidAddress),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidAddress {
    ZeroPort,
    TooMany,
    Missing,
}

/// The dialler can also reject the addresses or stop waiting for the lookup.
#[derive(Debug)]
pub enum ResolutionError {
    Lookup(LookupError),
    Invalid(InvalidAddress),
    QueueExpired,
    ResolverExpired,
}
impl fmt::Display for ResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lookup(e) => fmt::Display::fmt(e, f),
            Self::Invalid(e) => write!(f, "invalid lookup address ({e:?})"),
            Self::QueueExpired => f.write_str("deadline waiting for a lookup worker"),
            Self::ResolverExpired => f.write_str("deadline waiting for a resolver"),
        }
    }
}
impl std::error::Error for ResolutionError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Lookup(e) = self {
            Some(e)
        } else {
            None
        }
    }
}
impl straumr_base::QuotesNobody for ResolutionError {}
impl From<LookupError> for ResolutionError {
    fn from(e: LookupError) -> Self {
        Self::Lookup(e)
    }
}
impl From<ResolutionError> for DialError {
    fn from(e: ResolutionError) -> Self {
        match e {
            ResolutionError::Lookup(e) => e.into(),
            ResolutionError::Invalid(e) => Self::Invalid(e),
            ResolutionError::QueueExpired => Self::Expired(DialWait::Local),
            ResolutionError::ResolverExpired => Self::Expired(DialWait::Resolver),
        }
    }
}

impl From<LookupError> for DialError {
    fn from(error: LookupError) -> Self {
        match error {
            LookupError::Local(e) => Self::Local(e),
            LookupError::Missing(e) => Self::Unreachable(e),
            LookupError::Unknown(e) => Self::UnknownName(e),
            LookupError::TooMany => Self::Invalid(InvalidAddress::TooMany),
        }
    }
}
impl DialError {
    /// Classify a socket operation. Name service has its own codes.
    pub(super) fn of_system(e: io::Error) -> Self {
        let e = straumr_base::IoCause::from(e);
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
}

impl DialError {
    pub fn io_kind(&self) -> io::ErrorKind {
        match self {
            DialError::Invalid(InvalidAddress::TooMany) => io::ErrorKind::QuotaExceeded,
            DialError::Invalid(_) => io::ErrorKind::InvalidInput,
            DialError::Retired => io::ErrorKind::Other,
            _ => self.io().map_or(io::ErrorKind::TimedOut, io::Error::kind),
        }
    }
    /// The same in the words of the diagnostics.
    #[doc(hidden)]
    pub fn diagnostic(&self) -> crate::model::ConnectFailure {
        use crate::model::ConnectFailure as Failure;
        let code = |error: &io::Error| straumr_base::IoCode {
            kind: error.kind(),
            raw: self.raw_os_error(),
        };
        match self {
            Self::Local(error) => self
                .socket_failure()
                .map_or_else(|| Failure::Local(Some(code(error))), Failure::Socket),
            Self::NoRoute(error) => Failure::NoRoute(code(error)),
            Self::Unreachable(error) => Failure::Unreachable(code(error)),
            Self::UnknownName(error) | Self::Silent(error) => Failure::Silent(code(error)),
            Self::Retired => Failure::Transport(None),
            Self::Invalid(InvalidAddress::TooMany) => Failure::Local(Some(self.io_kind().into())),
            Self::Invalid(_) => Failure::Invalid,
            Self::Expired(_) => Failure::Timeout,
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
            Self::Retired => 2,
            Self::Invalid(_) => 4,
            Self::Expired(_) => 3,
            Self::UnknownName(_) | Self::Local(_) => 4,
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
        SocketError::of(self.io()?).map(SocketError::summary)
    }
    /// The failed abortive linger setting, if any.
    pub fn cleanup_error(&self) -> Option<&io::Error> {
        SocketError::of(self.io()?)?.cleanup.as_deref()
    }

    /// The OS code, including a shortage observed alongside a failed lookup.
    pub fn raw_os_error(&self) -> Option<i32> {
        let error = self.io()?;
        #[cfg(unix)]
        if let Some(pair) = error
            .get_ref()
            .and_then(|e| e.downcast_ref::<super::ResolverFailure>())
        {
            return pair.system.as_ref()?.raw_os_error();
        }
        straumr_host::failure::raw_os_error(error)
    }

    /// What the system or the resolver said, which is the `source()` too.
    pub fn io(&self) -> Option<&io::Error> {
        match self {
            Self::Local(e)
            | Self::NoRoute(e)
            | Self::Unreachable(e)
            | Self::UnknownName(e)
            | Self::Silent(e) => Some(e),
            Self::Invalid(_) | Self::Retired | Self::Expired(_) => None,
        }
    }
}

impl fmt::Debug for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, error) = match self {
            Self::Local(e) => ("Local", e),
            Self::NoRoute(e) => ("NoRoute", e),
            Self::Unreachable(e) => ("Unreachable", e),
            Self::UnknownName(e) => ("UnknownName", e),
            Self::Silent(e) => ("Silent", e),
            Self::Invalid(reason) => return reason.fmt(f),
            Self::Retired => return f.write_str("Retired"),
            Self::Expired(wait) => return f.debug_tuple("Expired").field(wait).finish(),
        };
        if let Some(info) = SocketError::of(error) {
            return f.debug_tuple(name).field(info).finish();
        }
        f.debug_tuple(name).field(error).finish()
    }
}
impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(info) = self.io().and_then(SocketError::of) {
            return fmt::Display::fmt(info, f);
        }
        f.write_str(match self {
            Self::Local(_) => "a socket or a name lookup of this host failed",
            Self::NoRoute(_) => "no address can be used from this host",
            Self::Unreachable(_) => "the name did not resolve, or nobody could be reached",
            Self::UnknownName(_) => "the resolver could not answer",
            Self::Silent(_) => "the system gave up waiting for an address",
            Self::Invalid(_) => "invalid dial endpoints",
            Self::Retired => "an older address attempt was retired",
            Self::Expired(_) => "the deadline ended the lookup or dial",
        })
    }
}
impl std::error::Error for DialError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.io().map(|e| e as _)
    }
}
impl straumr_base::QuotesNobody for DialError {}
/// Recover a dial failure sent through I/O, or classify a new system error.
impl From<io::Error> for DialError {
    fn from(error: io::Error) -> Self {
        error.downcast().unwrap_or_else(Self::of_system)
    }
}
/// With the kind of what the system said, and the `DialError` as the payload, so
/// that whose failure it was is not lost. [`DialError::from`] gets it back.
impl From<DialError> for io::Error {
    fn from(e: DialError) -> Self {
        let kind = e.io_kind();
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
    Peer(Coverage),
}

/// Until every address has been tried, another might still answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    Partial,
    All,
}
impl Coverage {
    pub(super) fn tried(all: bool) -> Self {
        if all { Self::All } else { Self::Partial }
    }
}

/// Hears what a lookup or a dial is waiting on as that changes, so that a
/// caller whose own deadline cuts it short knows what it interrupted. It is no
/// account of each step: after a local failure it is not told of the peers that
/// are still tried. The default ignores it.
#[derive(Clone, Default)]
pub struct DialWaitObserver(Option<straumr_base::Shared<dyn Fn(DialWait) + Send + Sync>>);

impl DialWaitObserver {
    /// `hear` can be called from the lookup worker's thread.
    pub fn new(hear: impl Fn(DialWait) + Send + Sync + 'static) -> Self {
        Self(Some(straumr_base::Shared::new(Arc::new(hear))))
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failures_are_classified_by_whose_they_are() {
        use io::ErrorKind::*;
        let class = |e: DialError| match e {
            DialError::Local(_) => "local",
            DialError::NoRoute(_) => "no route",
            DialError::Unreachable(_) => "unreachable",
            DialError::UnknownName(_) => "unknown",
            DialError::Silent(_) => "silent",
            DialError::Retired | DialError::Invalid(_) | DialError::Expired(_) => "expired",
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
        #[cfg(unix)]
        let shortage = rustix::io::Errno::MFILE.raw_os_error();
        #[cfg(windows)]
        let shortage = 10024; // WSAEMFILE
        let shortage = || io::Error::from_raw_os_error(shortage);
        assert_eq!(class(DialError::of_system(shortage())), "local");
        assert_eq!(class(DialError::from(shortage())), "local");
        #[cfg(unix)]
        let unsupported = rustix::io::Errno::AFNOSUPPORT.raw_os_error();
        #[cfg(windows)]
        let unsupported = 10047; // WSAEAFNOSUPPORT
        let family = || io::Error::from_raw_os_error(unsupported);
        assert_eq!(class(DialError::from(family())), "no route");
        assert_eq!(
            class(DialError::from(io::Error::other("no such name"))),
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
            assert_eq!(
                class(DialError::from(io::Error::from(kind))),
                expected,
                "{kind}"
            );
        }
        // Callers that only see the I/O error can still tell.
        let told = io::Error::from(DialError::of_system(TimedOut.into()));
        assert_eq!(told.kind(), TimedOut);
        let local = io::Error::from(DialError::Local(NotFound.into()));
        assert_eq!(local.kind(), NotFound);
        assert_eq!(class(DialError::from(local)), "local");
    }

    /// Each says something of its own, and what the system said comes after it.
    #[test]
    fn the_cause_is_the_source() {
        use std::error::Error as _;
        let io = || io::Error::from(io::ErrorKind::ConnectionRefused);
        for error in [
            DialError::Local(io().into()),
            DialError::NoRoute(io().into()),
            DialError::Unreachable(io().into()),
            DialError::UnknownName(io().into()),
            DialError::Silent(io().into()),
        ] {
            assert!(!error.to_string().contains(&io().to_string()), "{error}");
            let source = error.source().unwrap().downcast_ref::<io::Error>();
            assert_eq!(source.unwrap().kind(), io::ErrorKind::ConnectionRefused);
        }
        assert!(
            DialError::Expired(crate::socket::DialWait::Local)
                .source()
                .is_none()
        );
    }
}
