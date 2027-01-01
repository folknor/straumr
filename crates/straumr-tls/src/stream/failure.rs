//! Why a stream is over, kept so that every operation after it can say so.
//! `io::Error` is not `Clone`, and rebuilding one from its kind and text
//! would lose its cause.
use crate::tls::Error;
use core::fmt;
use std::io::{self, ErrorKind};

use straumr_base::Shown;

/// The payload of an error that is about the transport under TLS. Its source
/// is what the transport said.
struct TransportError(straumr_base::Shared<io::Error>);

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A count that cannot be is no word of the connection. The stream broke its contract.
        let impossible = self
            .0
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<straumr_base::BadCount>);
        f.write_str(
            match straumr_host::stream::terminal_timeout(self.0.kind()) {
                _ if impossible => "the stream under TLS reported an impossible byte count",
                Some(_) => "the connection under TLS timed out",
                None => "the connection under TLS failed",
            },
        )
    }
}

impl fmt::Debug for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportError")
            .field("source", &Shown::new(&*self.0))
            .finish()
    }
}

impl core::error::Error for TransportError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&*self.0)
    }
}
impl straumr_base::QuotesNobody for TransportError {}

struct Wait(straumr_base::panics::Contained<io::Error>);
impl fmt::Debug for Wait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerWait")
            .field("source", &Shown::new(&*self.0))
            .finish()
    }
}
impl fmt::Display for Wait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the wait for a TLS signature ended")
    }
}
impl core::error::Error for Wait
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&*self.0)
    }
}
impl straumr_base::QuotesNobody for Wait {}
pub(super) fn wait(e: io::Error) -> io::Error {
    io::Error::new(e.kind(), Wait(straumr_base::panics::Contained::new(e)))
}

/// The payload of the error that a call which panicked leaves behind. Nobody knows here
/// whose code it was, so it does not count as something the transport said.
#[derive(Debug)]
struct Panicked;

impl fmt::Display for Panicked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an earlier call of the TLS stream panicked")
    }
}

impl core::error::Error for Panicked
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Panicked {}

#[derive(Debug)]
struct Closed {
    by_peer: bool,
}

impl fmt::Display for Closed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.by_peer {
            f.write_str("the peer closed both sides of TLS")
        } else {
            f.write_str("the TLS write side is closed")
        }
    }
}
impl core::error::Error for Closed
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Closed {}

pub(super) fn closed(by_peer: bool) -> io::Error {
    io::Error::new(ErrorKind::BrokenPipe, Closed { by_peer })
}

/// Why an operation of this TLS stream failed. Only the immediate layer
/// is inspected. Pass errors obtained from the stream itself.
#[non_exhaustive]
pub enum StreamFailure<'a> {
    /// Local shutdown prevents the operation.
    Closed,
    /// A TLS 1.2 peer's close_notify ended our write side.
    PeerClosed,
    EarlierPanic,
    /// The transport ended before the authenticated end.
    Truncated(&'a Error),
    /// No evidence that a TLS driver produced this error.
    Unmarked,
    Wait(&'a io::Error),
    Tls(&'a Error),
    Transport(&'a io::Error),
}

impl<'a> StreamFailure<'a> {
    /// The TLS diagnostic, including an unauthenticated transport end.
    pub fn tls(&self) -> Option<&'a Error> {
        match self {
            Self::Tls(tls) | Self::Truncated(tls) => Some(tls),
            _ => None,
        }
    }
    /// Transport evidence for routing decisions. A bare I/O kind is insufficient.
    pub fn transport_loss(&self) -> bool {
        matches!(
            self,
            Self::PeerClosed | Self::Transport(_) | Self::Truncated(_)
        )
    }
    /// Whether this stream failed locally. An earlier panic says nothing
    /// about whose code panicked. It still happened on this host.
    pub fn local(&self) -> bool {
        match self {
            Self::Closed | Self::Wait(_) | Self::EarlierPanic => true,
            Self::Tls(e) => e.class() == crate::tls::TlsFailureClass::Local,
            Self::PeerClosed | Self::Transport(_) | Self::Truncated(_) | Self::Unmarked => false,
        }
    }
    pub fn of(error: &'a io::Error) -> Self {
        if let Some(tls) = Error::of(error) {
            return if matches!(tls, Error::Truncated) {
                Self::Truncated(tls)
            } else {
                Self::Tls(tls)
            };
        }
        if let Some(cause) = error.get_ref() {
            if let Some(Wait(e)) = cause.downcast_ref() {
                return Self::Wait(e);
            }
            if let Some(Closed { by_peer }) = cause.downcast_ref() {
                return if *by_peer {
                    Self::PeerClosed
                } else {
                    Self::Closed
                };
            }
            if cause.is::<Panicked>() {
                return Self::EarlierPanic;
            }
        }
        transport_error(error).map_or(Self::Unmarked, Self::Transport)
    }
}

/// Whether an application direction remains usable. A failed transport
/// can still leave earlier authenticated input to collect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamDirection {
    Open,
    Closed,
    Failed,
}

/// The immediate transport's original error, including its system code.
/// Applies equally during opening and to a failed stream. A blocking
/// suspension passes its retry token directly through the I/O traits.
pub fn transport_error(error: &io::Error) -> Option<&io::Error> {
    if let Some(timeout) = straumr_host::stream::Terminal::reported_by::<TransportError>(error) {
        return Some(timeout);
    }
    let payload = error.get_ref()?.downcast_ref::<TransportError>()?;
    Some(&payload.0)
}

/// Whose failure the error of a TLS stream was, in the words of the diagnostics.
#[doc(hidden)]
pub fn failure_cause(error: &io::Error) -> crate::model::TlsCause {
    use crate::model::TlsCause;
    match StreamFailure::of(error) {
        StreamFailure::Tls(error) | StreamFailure::Truncated(error) => {
            TlsCause::Tls(error.diagnostic())
        }
        StreamFailure::Transport(error) => {
            TlsCause::Transport(straumr_host::failure::io_code(error))
        }
        StreamFailure::Wait(e) => TlsCause::Wait(straumr_host::failure::io_code(e)),
        StreamFailure::EarlierPanic => TlsCause::EarlierPanic,
        StreamFailure::Unmarked => TlsCause::Unknown,
        StreamFailure::PeerClosed => TlsCause::PeerClosed,
        StreamFailure::Closed => TlsCause::Closed,
    }
}

#[derive(Clone)]
pub(super) enum Failure {
    /// Of TLS itself.
    Own(Error),
    Below(straumr_host::stream::Terminal),
    /// A call panicked, most likely in the transport.
    Panicked,
}

impl Failure {
    /// The transport has nothing more to read.
    pub(super) fn terminal(error: io::Error) -> Self {
        Self::Below(straumr_host::stream::Terminal::new(error))
    }

    /// Whether the transport said it. Only that is told beside a read, where nobody can see which
    /// of several streams it is about. Any other failure can name this TLS session, and comes as the
    /// error of a call, which each stream above makes its own.
    pub(super) fn of_transport(&self) -> bool {
        match self {
            Self::Below(..) => true,
            Self::Own(_) | Self::Panicked => false,
        }
    }

    /// Whether a read goes on to wait for input although this has ended the output, since its
    /// caller ends that wait.
    pub(super) fn is_waited_out(&self) -> bool {
        self.of_transport() && straumr_host::stream::waits_past_loss()
    }

    /// One and the same, however often it is asked for.
    pub(super) fn error(&self) -> io::Error {
        match self {
            Self::Own(error) => error.clone().into_io(),
            Self::Below(error) => {
                error.report::<TransportError>(|e| io::Error::new(e.kind(), TransportError(e)))
            }
            Self::Panicked => io::Error::other(Panicked),
        }
    }

    /// The transport's error itself, for when nobody can ask again. One that
    /// looks like an error of this TLS session stays wrapped.
    pub(super) fn into_original(self) -> io::Error {
        match self {
            Self::Below(error) => io::Error::new(
                error.original().kind(),
                TransportError(error.into_original()),
            ),
            failure => failure.error(),
        }
    }
}

/// Mark a transport failure at the opening boundary, even over nested TLS.
pub(super) fn opening(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), TransportError(error.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signer_wait_keeps_its_cause_until_the_last_drop() {
        use straumr_test_wait::hostile::Payload;
        let (cause, drops) = Payload::counted();
        let error = wait(io::Error::other(cause));
        let StreamFailure::Wait(original) = StreamFailure::of(&error) else {
            panic!()
        };
        assert!(original.get_ref().unwrap().is::<Payload>());
        assert_eq!(drops.count(), 0);
        drop(error);
        assert_eq!(drops.count(), 1);
    }

    #[test]
    fn terminal_timeouts_keep_the_transport_cause() {
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let failed = Failure::terminal(io::Error::new(kind, "cause")).error();
            assert_eq!(failed.kind(), ErrorKind::ConnectionAborted);
            assert_eq!(transport_error(&failed).unwrap().kind(), kind);
            assert_eq!(Failure::terminal(kind.into()).into_original().kind(), kind);
            let over = straumr_host::stream::over(kind.into());
            assert_eq!(over.kind(), failed.kind());
            assert!(transport_error(&over).is_none());
            assert_eq!(
                straumr_host::stream::ended_by(&failed).unwrap().kind(),
                kind
            );
            assert!(straumr_host::stream::timed_out(&failed));
            assert_eq!(straumr_host::stream::ended_by(&over).unwrap().kind(), kind);
        }
    }

    /// A stream that timed out below the transport, and a transport that did below a stream.
    #[test]
    fn either_wrapper_is_shown_inside_of_the_other() {
        let known = || io::Error::new(ErrorKind::TimedOut, Error::BadRecordMac);
        let secret = || io::Error::new(ErrorKind::TimedOut, "secret");
        for (below, ours) in [(known(), true), (secret(), false)] {
            let error = Failure::terminal(straumr_host::stream::over(below)).error();
            let shown = std::format!("{error:?}");
            let (outer, inner) = shown.split_once("TransportError").unwrap();
            assert!(!outer.contains("Over") && inner.contains("Over"), "{shown}");
            assert_eq!(shown.contains("BadRecordMac"), ours, "{shown}");
            assert!(shown.contains("TimedOut") && !shown.contains("secret"));
        }
        for (below, ours) in [(known(), true), (secret(), false)] {
            let error = straumr_host::stream::over(opening(below));
            let shown = std::format!("{error:?}");
            let (outer, inner) = shown.split_once("Over").unwrap();
            assert!(!outer.contains("TransportError"), "{shown}");
            assert!(inner.contains("TransportError"), "{shown}");
            assert_eq!(shown.contains("BadRecordMac"), ours, "{shown}");
            assert!(shown.contains("TimedOut") && !shown.contains("secret"));
        }
    }

    #[test]
    fn local_markers_belong_only_to_the_stream_that_created_them() {
        use crate::model::TlsCause;
        assert_eq!(
            failure_cause(&Failure::Panicked.error()),
            TlsCause::EarlierPanic
        );
        assert_eq!(failure_cause(&closed(true)), TlsCause::PeerClosed);
        assert_eq!(
            failure_cause(&wait(ErrorKind::TimedOut.into())),
            TlsCause::Wait(ErrorKind::TimedOut.into())
        );
        assert_eq!(failure_cause(&closed(false)), TlsCause::Closed);
        for error in [
            closed(false),
            Failure::Panicked.error(),
            wait(io::Error::other("wait")),
        ] {
            assert!(StreamFailure::of(&error).local());
            assert!(!StreamFailure::of(&Failure::terminal(error).error()).local());
        }
        for error in [
            Failure::Panicked.error(),
            closed(false),
            io::Error::other("transport"),
        ] {
            let expected = TlsCause::Transport(straumr_host::failure::io_code(&error));
            assert_eq!(failure_cause(&Failure::terminal(error).error()), expected);
        }
    }

    #[test]
    fn a_code_is_repeated_and_survives_a_conversion() {
        // An arbitrary code for the round trip on every platform.
        let original = io::Error::from_raw_os_error(104);
        let kind = original.kind();
        let error = Failure::terminal(original).error();
        assert_eq!(
            (
                error.kind(),
                transport_error(&error).unwrap().raw_os_error()
            ),
            (kind, Some(104))
        );
        #[cfg(unix)]
        {
            let code = rustix::io::Errno::TIMEDOUT.raw_os_error();
            let timeout = io::Error::from_raw_os_error(code);
            assert_eq!(timeout.kind(), ErrorKind::TimedOut);
            let error = Failure::terminal(timeout).error();
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
            let said = transport_error(&error).unwrap();
            assert_eq!(said.raw_os_error(), Some(code));
        }
    }

    /// TLS over TLS, as to an origin through an https proxy.
    #[test]
    fn an_error_of_tls_below_is_not_taken_for_our_own() {
        let below = || Error::BadRecordMac.into_io();
        assert_eq!(Error::of(&below()), Some(&Error::BadRecordMac));
        for error in [
            Failure::terminal(below()).error(),
            Failure::terminal(below()).into_original(),
        ] {
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(Error::of(&error), None);
            let said = transport_error(&error).unwrap();
            assert_eq!(Error::of(said), Some(&Error::BadRecordMac));
        }
        const QUIET: Error = Error::Limit(crate::tls::TlsLimit::QuietBytes);
        let own = Failure::Own(QUIET).error();
        assert_eq!(Error::of(&own), Some(&QUIET));
        assert!(transport_error(&own).is_none());
    }
}
