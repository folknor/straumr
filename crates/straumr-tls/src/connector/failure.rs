//! What failed under ureq, said by whoever saw it and carried past ureq to the caller.
use crate::model::TlsFailureClass;
use crate::{StreamFailure, stream::transport_error, tls::Error};
use alloc::boxed::Box;
use core::fmt;
use std::io;
use straumr_base::Shown;

/// The payload of every `ureq::Error::Other` that comes from this module.
///
/// `Error::Io` would not do. ureq takes three of its kinds for the end of a body without a
/// length, so whoever cuts the connection could shorten one unnoticed, and its decompression
/// makes any I/O error one of its own that nobody can open. An error of its own type ureq
/// passes on as it is, also through the `io::Error` of a body's reader.
pub(super) enum Failure {
    /// The host in the URL is no name or address that a certificate can be checked for.
    ServerName,
    /// The resolver and transport disagree about whether TLS is required.
    TlsMismatch,
    /// Buffer sizes must be positive.
    ZeroBuffer(super::UreqBuffer),
    Lookup(straumr_base::IoCause),
    Dial(straumr_base::IoCause),
    /// As the [`TlsStream`](crate::TlsStream) returned it.
    Stream {
        during: Operation,
        error: straumr_base::IoCause,
    },
}

#[derive(Clone, Copy)]
pub(super) enum Operation {
    Handshake,
    Read,
    Write,
    Flush,
}

/// The destination of a connector operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UreqRole {
    /// The requested host, including a redirect target.
    Origin,
    /// A proxy contacted by the connector chain.
    Proxy,
    /// A custom chain or unmarked error.
    #[default]
    Unknown,
}
/// Where an error was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UreqStage {
    /// Checking transport settings.
    Configuration,
    /// Checking the host name.
    Name,
    /// Resolving a name.
    Lookup,
    /// Opening the transport.
    Dial,
    /// Starting or completing TLS.
    Handshake,
    /// Reading from TLS.
    Read,
    /// Writing a whole block.
    Write,
    /// Flushing an accepted block.
    Flush,
}
/// The innermost known failure. Only wrappers owned by the connector or ureq are opened.
#[derive(Clone, Copy)]
pub struct UreqReport<'a> {
    /// The classification for the caller.
    pub failure: UreqFailure<'a>,
    /// The peer of the failed operation, if known.
    pub role: UreqRole,
    /// The operation, when marked by the connector.
    pub stage: Option<UreqStage>,
    start: Layer<'a>,
    /// The original I/O error, when available. It can include sensitive text.
    pub cause: Option<&'a io::Error>,
}
struct Marked {
    role: UreqRole,
    failure: Failure,
}
impl fmt::Debug for Marked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.failure.fmt(f)
    }
}
impl fmt::Display for Marked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.failure.fmt(f)
    }
}
impl core::error::Error for Marked
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.failure.source()
    }
}
impl straumr_base::QuotesNobody for Marked {}
impl Failure {
    pub(super) fn at(self, role: UreqRole) -> ureq::Error {
        ureq::Error::Other(Box::new(Marked {
            role,
            failure: self,
        }))
    }
    fn stage(&self) -> UreqStage {
        match self {
            Self::ZeroBuffer(_) | Self::TlsMismatch => UreqStage::Configuration,
            Self::ServerName => UreqStage::Name,
            Self::Dial(_) => UreqStage::Dial,
            Self::Lookup(_) => UreqStage::Lookup,
            Self::Stream { during, .. } => match during {
                Operation::Handshake => UreqStage::Handshake,
                Operation::Read => UreqStage::Read,
                Operation::Write => UreqStage::Write,
                Operation::Flush => UreqStage::Flush,
            },
        }
    }
}

/// The error of ureq that `error` carries.
pub(super) fn carried(error: &io::Error) -> Option<&ureq::Error> {
    error.get_ref()?.downcast_ref()
}

impl Failure {
    /// Somebody else's error goes no further than `source()`: it may quote anything.
    fn cause(&self) -> Option<&io::Error> {
        match self {
            Self::ZeroBuffer(_) | Self::TlsMismatch | Self::ServerName => None,
            Self::Lookup(error) | Self::Dial(error) => Some(error),
            Self::Stream { error, .. } => Some(transport_error(error).unwrap_or(error)),
        }
    }

    /// The error of the TLS over this very connection.
    fn tls(&self) -> Option<&Error> {
        match self {
            Self::Stream { error, .. } => StreamFailure::of(error).tls(),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Layer<'a> {
    Request(&'a ureq::Error),
    Body(&'a io::Error),
    Mark(&'a Marked),
    Transport(&'a io::Error),
}
impl<'a> UreqReport<'a> {
    /// Inspect a request error, including any marked failure below TLS.
    pub fn of(error: &'a ureq::Error) -> Option<Self> {
        Self::walk(Layer::Request(error))
    }
    /// Inspect an error returned by the body reader.
    pub fn of_body(error: &'a io::Error) -> Option<Self> {
        Self::walk(Layer::Body(error))
    }
    fn walk(start: Layer<'a>) -> Option<Self> {
        let mut layer = start;
        let mut last = None;
        let failure = loop {
            if let Layer::Mark(mark) = layer {
                last = Some(mark);
            }
            match layer.step()? {
                Ok(next) => layer = next,
                Err(failure) => break failure,
            }
        };
        Some(Self {
            failure,
            start,
            role: last.map_or(UreqRole::Unknown, |m| m.role),
            stage: last.map(|m| m.failure.stage()),
            cause: last.and_then(|m| m.failure.cause()),
        })
    }

    /// Enclosing connector operations, outermost first. The innermost
    /// operation is reported separately by [`Self::role`] and [`Self::stage`].
    pub fn enclosing(&self) -> impl Iterator<Item = (UreqRole, UreqStage)> + 'a {
        let mut layer = Some(self.start);
        let mut prior = None;
        core::iter::from_fn(move || {
            loop {
                let current = layer.take()?;
                layer = current.step()?.ok();
                if let Layer::Mark(mark) = current
                    && let Some(pair) = prior.replace((mark.role, mark.failure.stage()))
                {
                    return Some(pair);
                }
            }
        })
    }
}

impl<'a> Layer<'a> {
    fn step(self) -> Option<Result<Self, UreqFailure<'a>>> {
        let next = match self {
            Layer::Request(error) => match error {
                ureq::Error::Timeout(reason) => return Some(Err(UreqFailure::Timeout(*reason))),
                ureq::Error::HostNotFound => return Some(Err(UreqFailure::Lookup(None))),
                ureq::Error::Io(error) => Layer::Body(error),
                ureq::Error::Other(other) => Layer::Mark(other.downcast_ref()?),
                _ => return None,
            },
            Layer::Body(error) => match carried(error) {
                Some(error) => Layer::Request(error),
                None => return Some(Err(UreqFailure::Io(error))),
            },
            Layer::Mark(mark) => match &mark.failure {
                Failure::ZeroBuffer(buffer) => return Some(Err(UreqFailure::ZeroBuffer(*buffer))),
                Failure::TlsMismatch => return Some(Err(UreqFailure::TlsMismatch)),
                Failure::ServerName => return Some(Err(UreqFailure::ServerName)),
                Failure::Lookup(error) => return Some(Err(UreqFailure::Lookup(Some(error)))),
                Failure::Dial(error) => return Some(Err(UreqFailure::Connection(error))),
                Failure::Stream { error, .. } => match StreamFailure::of(error) {
                    StreamFailure::Truncated(_) | StreamFailure::PeerClosed => {
                        return Some(Err(UreqFailure::Connection(error)));
                    }
                    StreamFailure::Tls(tls) => {
                        return Some(Err(match tls.class() {
                            TlsFailureClass::Peer => UreqFailure::Peer(tls),
                            TlsFailureClass::Local => UreqFailure::Local(tls),
                            TlsFailureClass::Truncated => UreqFailure::Connection(error),
                        }));
                    }
                    StreamFailure::Transport(e) => Layer::Transport(e),
                    StreamFailure::Unmarked => Layer::Transport(error),
                    StreamFailure::EarlierPanic
                    | StreamFailure::Closed
                    | StreamFailure::Wait(_) => return Some(Err(UreqFailure::LocalDriver(error))),
                },
            },
            Layer::Transport(said) => match carried(said) {
                Some(ureq::Error::Timeout(reason)) => {
                    return Some(Err(UreqFailure::Timeout(*reason)));
                }
                Some(ureq::Error::Io(error)) => Layer::Transport(error),
                Some(ureq::Error::Other(other)) => match other.downcast_ref() {
                    Some(mark) => Layer::Mark(mark),
                    None => return Some(Err(UreqFailure::Io(said))),
                },
                Some(_) => return Some(Err(UreqFailure::Io(said))),
                None if Error::of(said).is_some() => return Some(Err(UreqFailure::Io(said))),
                None => return Some(Err(UreqFailure::Connection(said))),
            },
        };
        Some(Ok(next))
    }
}

#[cfg(test)]
fn below(said: &io::Error) -> UreqFailure<'_> {
    UreqReport::walk(Layer::Transport(said)).unwrap().failure
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroBuffer(super::UreqBuffer::Input) => {
                f.write_str("zero ureq input buffer size")
            }
            Self::ZeroBuffer(super::UreqBuffer::Output) => {
                f.write_str("zero ureq output buffer size")
            }
            Self::TlsMismatch => f.write_str("inconsistent TLS requirement"),
            Self::ServerName => f.write_str("invalid TLS server name"),
            Self::Lookup(_) => f.write_str("the lookup of the host failed"),
            Self::Dial(_) => f.write_str("the connection could not be set up"),
            Self::Stream { error, .. } => match StreamFailure::of(error) {
                StreamFailure::Tls(tls) | StreamFailure::Truncated(tls) => tls.fmt(f),
                StreamFailure::PeerClosed => f.write_str("the peer closed both sides of TLS"),
                failure if failure.local() => f.write_str("the local TLS driver failed"),
                _ => f.write_str("the connection under TLS failed"),
            },
        }
    }
}
impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, error) = match self {
            Self::TlsMismatch => return f.write_str("TlsMismatch"),
            Self::ServerName => return f.write_str("ServerName"),
            Self::ZeroBuffer(buffer) => return f.debug_tuple("ZeroBuffer").field(buffer).finish(),
            Self::Lookup(error) => ("Lookup", error),
            Self::Dial(error) => ("Dial", error),
            Self::Stream { error, .. } => ("Stream", error),
        };
        f.debug_tuple(name).field(error).finish()
    }
}
impl core::error::Error for Failure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self.tls() {
            Some(tls) => tls.source(),
            None => self.cause().map(|error| error as _),
        }
    }
}
impl straumr_base::QuotesNobody for Failure {}

/// Which layer failed under a call of ureq with a [`TlsConnector`](crate::TlsConnector).
///
/// ```
/// use straumr_tls::UreqFailure;
/// fn is_worth_another_try(error: &ureq::Error) -> bool {
///     match UreqFailure::of(error) {
///         Some(UreqFailure::Timeout(_) | UreqFailure::Connection(_) | UreqFailure::Lookup(_)) => true,
///         // Nobody here knows whose it is, but this caller sends no body from a reader.
///         Some(UreqFailure::Io(io)) => io.kind() == std::io::ErrorKind::UnexpectedEof,
///         _ => false,
///     }
/// }
/// ```
///
/// This names a layer and gives no advice. Whether the server has acted on the request, or
/// may get it twice, is for the caller to know.
///
/// With a proxy each of these can be about the way to the proxy as well. What an HTTP or HTTPS
/// proxy answers when it is asked for a tunnel has an error of ureq's own, and there is `None`
/// for it here. A refusal is `ureq::Error::ConnectProxyFailed`, and so is an HTTP proxy that
/// ends the connection without an answer. To a request that is forwarded, as those for
/// `http` URLs are by default, the proxy answers as a server does: its refusal is a status, and a
/// connection that ends before the answer is judged like that of a server. A SOCKS proxy that
/// refuses, or closes the connection before it has answered, is [`Io`](Self::Io).
///
/// # What it cannot tell
///
/// A request body that is read from the response of another request fails with the failure of
/// that one, and is taken for one of this request. A reader keeps out of this by giving its
/// errors as `io::Error::other(ureq::Error::Other(..))`, for which there is `None` here.
///
/// ureq hides what broke the connection behind `Error::Json`, if it reads the JSON right off
/// the connection. If `is_io()` of the error in there is true, `io::Error::from` gives the
/// error back, for [`of_body`](Self::of_body). Any other error about the JSON says nothing
/// about the connection, though the conversion makes an `io::Error` of it too.
///
/// `Agent::shutdown` ends a call that waits for TLS as a cut connection would.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum UreqFailure<'a> {
    /// The timeout as ureq names it. As a rule a limit from its configuration has run out, but
    /// ureq says it also where the system gave up on a connection.
    Timeout(ureq::Timeout),
    /// The host is no name or address that a certificate can be checked for.
    ServerName,
    /// The resolver and transport disagree about whether TLS is required.
    TlsMismatch,
    /// Buffer sizes must be positive.
    ZeroBuffer(super::UreqBuffer),
    /// The host was not found, or has no address of the family that ureq is to use, which is
    /// `None`. An error of the lookup itself is here with an agent from
    /// [`TlsConnector::agent`](crate::TlsConnector::agent), and is [`Io`](Self::Io) in a chain
    /// made by hand.
    Lookup(Option<&'a io::Error>),
    /// The connection could not be set up, or it broke. A socket that this machine cannot
    /// have is here too, so look at the error.
    ///
    /// The kind is what the system or the transport said, also after the first bytes of an
    /// answer. For a connection that ended, where the transport calls that no error, it is
    /// `UnexpectedEof`, and [`tls::Error::of`](Error::of) gives
    /// [`Truncated`](Error::Truncated).
    ///
    /// A refused connection is here only with an agent from
    /// [`TlsConnector::agent`](crate::TlsConnector::agent), and is [`Io`](Self::Io) in a chain
    /// made by hand.
    Connection(&'a io::Error),
    /// The peer's TLS: its certificate was refused, it sent an alert, something that TLS or
    /// the policy does not permit, or more than this side takes.
    Peer(&'a Error),
    /// TLS on this side: no entropy, no time to check a certificate at, a verifier that could
    /// not check, or a key that is used up.
    Local(&'a Error),
    /// Local shutdown, an earlier panic or a failed wait. Inspect with
    /// [StreamFailure::of] for the precise cause.
    LocalDriver(&'a io::Error),
    /// An I/O error of which nobody knows what it is about. The connection is not ruled out.
    ///
    /// The reader of a request body can fail with it, a TLS error included, and one that
    /// reads text can find a body that is no UTF-8. With a connector chain made by hand it is
    /// also what the lookup and TCP say, and a transport of others under this TLS can fail
    /// with something that only it understands. ureq itself gives `UnexpectedEof` for an answer
    /// that ends too early though the server closed TLS as it should, and for one that does so
    /// without TLS. Its decompression can turn that into an error of its own. For an agent that
    /// was shut down it gives `NotConnected`. What a SOCKS proxy refuses is here with only a text
    /// of ureq's to say why.
    Io(&'a io::Error),
}

impl<'a> UreqFailure<'a> {
    /// What failed, or `None` for what only ureq has a name for: a status, a broken rule of
    /// HTTP, a limit on sizes, a tunnel that an HTTP proxy refused, a chain that gave no connection.
    ///
    /// ```
    /// # use straumr_tls::UreqFailure;
    /// assert!(UreqFailure::of(&ureq::Error::StatusCode(500)).is_none());
    /// ```
    pub fn of(error: &'a ureq::Error) -> Option<Self> {
        UreqReport::of(error).map(|report| report.failure)
    }

    /// As [`of`](Self::of), for what the reader of a response body gave.
    pub fn of_body(error: &'a io::Error) -> Option<Self> {
        UreqReport::of_body(error).map(|report| report.failure)
    }
}

/// An error that somebody else made may quote anything, so it is shown by [`Shown`].
impl fmt::Debug for UreqFailure<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown = |error| Shown::new(error);
        match self {
            Self::Timeout(reason) => f.debug_tuple("Timeout").field(reason).finish(),
            Self::ZeroBuffer(buffer) => f.debug_tuple("ZeroBuffer").field(buffer).finish(),
            Self::TlsMismatch => f.write_str("TlsMismatch"),
            Self::ServerName => f.write_str("ServerName"),
            Self::Lookup(error) => f
                .debug_tuple("Lookup")
                .field(&error.map(|error| shown(error)))
                .finish(),
            Self::Connection(error) => f.debug_tuple("Connection").field(&shown(*error)).finish(),
            Self::Peer(error) => f.debug_tuple("Peer").field(error).finish(),
            Self::LocalDriver(error) => f.debug_tuple("LocalDriver").field(&shown(*error)).finish(),
            Self::Local(error) => f.debug_tuple("Local").field(error).finish(),
            Self::Io(error) => f.debug_tuple("Io").field(&shown(*error)).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{
        AlertDescription, CertificateReason, ConfigError, ProtocolFault, RecordRule, TlsLimit,
        VersionFault,
    };
    use alloc::{format, string::ToString};
    use core::error::Error as _;
    use io::ErrorKind;
    use ureq::Timeout;

    /// As it reaches the caller, straight and by way of a body's reader, whose error is of
    /// the kind that ends no body and goes back to what it was.
    fn handshake(error: io::Error) -> Failure {
        Failure::Stream {
            during: Operation::Handshake,
            error: error.into(),
        }
    }

    fn told(error: ureq::Error, check: impl Fn(Option<UreqFailure<'_>>)) {
        check(UreqFailure::of(&error));
        let read = error.into_io();
        check(UreqFailure::of_body(&read));
        check(UreqFailure::of(&read.into()));
    }

    #[test]
    fn every_failure_of_a_stream_has_its_layer() {
        told(
            handshake(crate::stream::earlier_panic()).at(UreqRole::Origin),
            |failure| {
                assert!(
                    matches!(failure, Some(UreqFailure::LocalDriver(e)) if matches!(StreamFailure::of(e), StreamFailure::EarlierPanic))
                );
            },
        );
        for (error, peer) in [
            (Error::Certificate(CertificateReason::Expired.into()), true),
            (Error::AlertReceived(AlertDescription::InternalError), true),
            (Error::AlertReceived(AlertDescription::CloseNotify), true),
            (ProtocolFault::PskOrder.into(), true),
            (RecordRule::EmptyHandshake.into(), true),
            (VersionFault::Tls13NotSelected.into(), true),
            (
                Error::Internal(crate::tls::InternalFault::RecordEpoch),
                false,
            ),
            (
                Error::Exporter(crate::tls::ExporterFault::ReservedLabel),
                false,
            ),
            (
                Error::RsaSigning(straumr_crypto::rsa::SignError::PssCapacity {
                    available: 64,
                    digest: 32,
                    salt: 32,
                }),
                false,
            ),
            (Error::BadRecordMac, true),
            (Error::NotTls, true),
            (Error::Limit(TlsLimit::QuietBytes), true),
            (Error::Limit(TlsLimit::CertificateMessage(1024)), true),
            (Error::Limit(TlsLimit::HandshakeMessage), true),
            (
                Error::Internal(crate::tls::InternalFault::RecordLength),
                false,
            ),
            (Error::ExtendedMasterSecretRequired, true),
            (
                Error::Entropy(straumr_crypto::rng::RngError::Entropy(
                    straumr_base::entropy::EntropyError::Unavailable,
                )),
                false,
            ),
            (Error::NoVerificationTime, false),
            (
                Error::VerifierUnavailable(crate::tls::VerifierUnavailable::new("busy")),
                false,
            ),
            (Error::Limit(TlsLimit::WriteKeyRecords(23_726_566)), false),
        ] {
            let stream = handshake(error.clone().into_io());
            told(stream.at(UreqRole::Unknown), |failure| match failure {
                Some(UreqFailure::Peer(found)) if peer => assert_eq!(*found, error),
                Some(UreqFailure::Local(found)) if !peer => assert_eq!(*found, error),
                other => panic!("{error:?}: {other:?}"),
            });
        }
        let end = || Error::Truncated.into_io();
        told(handshake(end()).at(UreqRole::Unknown), |failure| {
            let Some(UreqFailure::Connection(found)) = failure else {
                panic!("{failure:?}");
            };
            assert_eq!(found.kind(), ErrorKind::UnexpectedEof);
            assert_eq!(Error::of(found), Some(&Error::Truncated));
        });
    }

    #[test]
    fn what_a_transport_says_is_as_good_as_its_evidence() {
        let kind = |error: ureq::Error| {
            let said = error.into_io();
            match below(&said) {
                UreqFailure::Connection(error) => Ok(error.kind()),
                other => Err(format!("{other:?}")),
            }
        };
        let reset = || io::Error::from(ErrorKind::ConnectionReset);
        let marked = |e| handshake(crate::stream::marked_transport(e)).at(UreqRole::Origin);
        assert_eq!(kind(marked(reset())), Ok(ErrorKind::ConnectionReset));
        assert!(matches!(
            UreqFailure::of(&marked(Error::BadRecordMac.into_io())),
            Some(UreqFailure::Io(_))
        ));
        assert_eq!(kind(reset().into()), Ok(ErrorKind::ConnectionReset));
        // As the adapter for TLS wraps what a block's second try could repeat.
        let whole = ureq::Error::Other(Box::new(io::Error::other("secret")));
        let wrapped = io::Error::other(ureq::Error::Io(ErrorKind::WouldBlock.into()));
        assert!(matches!(below(&wrapped),
            UreqFailure::Connection(e) if e.kind() == ErrorKind::WouldBlock));
        let foreign = io::Error::new(ErrorKind::Interrupted, Error::BadRecordMac);
        let wrapped = io::Error::other(ureq::Error::Io(foreign));
        assert!(matches!(below(&wrapped), UreqFailure::Io(_)));
        // The layer below was a connector of ours, and knows.
        let mac = || Error::BadRecordMac.into_io();
        assert_eq!(
            kind(handshake(mac()).at(UreqRole::Unknown)).unwrap_err(),
            "Peer(BadRecordMac)"
        );
        // One of others knows, and cannot tell us.
        assert_eq!(kind(whole).unwrap_err(), "Io(Custom { kind: Other, .. })");
        assert_eq!(
            kind(ureq::Error::Tls("t")).unwrap_err(),
            "Io(Custom { kind: Other, .. })"
        );
        assert!(kind(mac().into()).unwrap_err().starts_with("Io("));
        let late = kind(ureq::Error::Timeout(Timeout::Await100));
        assert_eq!(late.unwrap_err(), "Timeout(Await100)");
    }

    #[test]
    fn what_is_not_ours_is_not_judged() {
        for error in [
            Error::BadRecordMac.into_io(),
            io::Error::new(
                ErrorKind::InvalidInput,
                ConfigError::InvalidServerName(crate::tls::ReferenceNameError::InvalidDns),
            ),
            ErrorKind::ConnectionReset.into(),
        ] {
            told(error.into(), |failure| {
                assert!(matches!(failure, Some(UreqFailure::Io(_))), "{failure:?}");
            });
        }
        for error in [
            ureq::Error::StatusCode(500),
            ureq::Error::ConnectionFailed,
            ureq::Error::BodyExceedsLimit(1),
            ureq::Error::Other("a reader's own".into()),
        ] {
            told(error, |failure| assert!(failure.is_none(), "{failure:?}"));
        }
        told(ureq::Error::HostNotFound, |failure| {
            assert!(matches!(failure, Some(UreqFailure::Lookup(None))));
        });
    }

    /// `source()` alone has the words of others.
    #[test]
    fn nobody_else_is_quoted() {
        let secret = || io::Error::other("secret");
        for failure in [
            Failure::Lookup(secret().into()),
            Failure::Dial(secret().into()),
            handshake(secret()),
        ] {
            assert_eq!(failure.source().unwrap().to_string(), "secret");
            let error = failure.at(UreqRole::Unknown);
            let shown = format!("{error} {error:?} {:?}", UreqFailure::of(&error));
            assert!(!shown.contains("secret"), "{shown}");
        }
        // Nor is anybody of ours left out.
        let ours = || io::Error::other(Error::BadRecordMac);
        for failure in [
            |e: io::Error| Failure::Lookup(e.into()),
            |e: io::Error| Failure::Dial(e.into()),
            handshake,
        ]
        .map(|of| of(ours()))
        {
            let shown = format!("{:?}", failure.at(UreqRole::Unknown));
            assert!(shown.contains("BadRecordMac"), "{shown}");
        }
        // One that only passes a TLS error on is no link of its own.
        let tls = Error::Entropy(straumr_crypto::rng::RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable,
        ));
        let failure = handshake(tls.clone().into_io());
        assert_eq!(failure.to_string(), tls.to_string());
        assert_eq!(
            failure.source().unwrap().to_string(),
            tls.source().unwrap().to_string()
        );
    }

    #[test]
    fn wrapped_handshakes_keep_their_role_and_stage() {
        for role in [UreqRole::Proxy, UreqRole::Origin] {
            let mut inner = handshake(Error::BadRecordMac.into_io()).at(role);
            for _ in 0..256 {
                inner = ureq::Error::Io(io::Error::other(inner));
            }
            let outer = Failure::Stream {
                during: Operation::Read,
                error: crate::stream::marked_transport(io::Error::other(inner)).into(),
            }
            .at(UreqRole::Origin);
            let body = io::Error::other(outer);
            for report in [
                UreqReport::of_body(&body),
                UreqReport::of(carried(&body).unwrap()),
            ] {
                let report = report.unwrap();
                assert!(report.enclosing().eq([(UreqRole::Origin, UreqStage::Read)]));
                assert_eq!(
                    (report.role, report.stage, report.enclosing().count()),
                    (role, Some(UreqStage::Handshake), 1)
                );
                assert!(matches!(
                    report.failure,
                    UreqFailure::Peer(Error::BadRecordMac)
                ));
                assert_eq!(Error::of(report.cause.unwrap()), Some(&Error::BadRecordMac));
            }
        }
        let mut err = Error::BadRecordMac.into_io();
        for _ in 0..256 {
            err = io::Error::other(ureq::Error::Io(err));
        }
        let report = UreqReport::of_body(&err).unwrap();
        assert!(matches!(report.failure, UreqFailure::Io(_)));
        assert_eq!((report.role, report.stage), (UreqRole::Unknown, None));
    }
}
