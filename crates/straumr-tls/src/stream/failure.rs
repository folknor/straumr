//! Why a stream is over, kept so that every operation after it can say so.
//! `io::Error` is not `Clone`, and rebuilding one from its kind and text
//! would lose its cause.
use crate::tls::Error;
use alloc::sync::Arc;
use core::fmt;
use std::io::{self, ErrorKind};

use straumr_base::{Known, Shown};

/// The payload of an error that is about the transport under TLS. Its source
/// is what the transport said.
struct TransportError(Arc<io::Error>);

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A count that cannot be is no word of the connection. The stream broke its contract.
        let impossible = self
            .0
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<straumr_base::BadCount>);
        f.write_str(match straumr_time::terminal_timeout(self.0.kind()) {
            _ if impossible => "the stream under TLS reported an impossible byte count",
            Some(_) => "the connection under TLS timed out",
            None => "the connection under TLS failed",
        })
    }
}

impl fmt::Debug for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Shown::new(self, crate::known).fmt(f)
    }
}

impl core::error::Error for TransportError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&*self.0)
    }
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

impl core::error::Error for Panicked where Self: Send + Sync + 'static {}

#[derive(Debug)]
struct Closed;

impl fmt::Display for Closed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the TLS write side is closed")
    }
}
impl core::error::Error for Closed where Self: Send + Sync + 'static {}

pub(super) fn closed() -> io::Error {
    io::Error::new(ErrorKind::BrokenPipe, Closed)
}

/// Why an operation of this TLS stream failed. Only the immediate layer
/// is inspected. Pass errors obtained from the stream itself.
#[non_exhaustive]
pub enum StreamFailure<'a> {
    Closed,
    EarlierPanic,
    Tls(&'a Error),
    Transport(&'a io::Error),
}

impl<'a> StreamFailure<'a> {
    pub fn of(error: &'a io::Error) -> Self {
        if let Some(tls) = Error::of(error) {
            return Self::Tls(tls);
        }
        if let Some(cause) = error.get_ref() {
            if cause.is::<Closed>() {
                return Self::Closed;
            }
            if cause.is::<Panicked>() {
                return Self::EarlierPanic;
            }
        }
        Self::Transport(transport_error(error).unwrap_or(error))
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

/// The payloads of this module, for [`crate::known`].
pub(crate) fn known<'a>(error: &'a (dyn core::error::Error + 'static)) -> Option<Known<'a>> {
    if let Some(TransportError(source)) = error.downcast_ref() {
        return Some(Known::Around("TransportError", source));
    }
    Known::plain::<Panicked>(error).or_else(|| Known::plain::<Closed>(error))
}

/// What the transport under a [`TlsStream`](crate::TlsStream) said, if the
/// stream passed that on as its own error. `None` for an error that is the
/// transport's own, as one with a code of the operating system is, and for an
/// error of TLS, which [`tls::Error::of`](crate::tls::Error::of) finds.
///
/// It looks at this one error and never further down its chain.
pub fn transport_error(error: &io::Error) -> Option<&io::Error> {
    let payload = error.get_ref()?.downcast_ref::<TransportError>()?;
    Some(&payload.0)
}

/// Whose failure the error of a TLS stream was, in the words of the diagnostics.
#[doc(hidden)]
pub fn failure_cause(error: &io::Error) -> straumr_diagnostics::TlsCause {
    use straumr_diagnostics::TlsCause;
    match StreamFailure::of(error) {
        StreamFailure::Tls(error) => TlsCause::Tls(error.diagnostic()),
        StreamFailure::Transport(error) => TlsCause::Transport(error.kind()),
        StreamFailure::EarlierPanic => TlsCause::Unknown,
        StreamFailure::Closed => TlsCause::Closed,
    }
}

#[derive(Clone)]
pub(super) enum Failure {
    /// Of TLS itself.
    Own(Error),
    /// Of the operating system, which its code says in full.
    System(i32),
    /// Anything else the transport said, under the kind it is reported with.
    Below(ErrorKind, Arc<io::Error>),
    /// A call panicked, most likely in the transport.
    Panicked,
}

impl Failure {
    /// The transport has nothing more to read.
    pub(super) fn input(error: io::Error) -> Self {
        match error.raw_os_error() {
            Some(code) => Self::System(code),
            None => Self::Below(error.kind(), Arc::new(error)),
        }
    }

    /// The transport takes nothing more, or an asynchronous one gives nothing
    /// more. For whoever writes or reads a timeout is a call to go on, which this
    /// is not.
    pub(super) fn terminal(error: io::Error) -> Self {
        match straumr_time::terminal_timeout(error.kind()) {
            Some(kind) => Self::Below(kind, Arc::new(error)),
            None => Self::input(error),
        }
    }

    /// Whether the transport said it. Only that is told beside a read, where nobody can see which
    /// of several streams it is about. Any other failure can name this TLS session, and comes as the
    /// error of a call, which each stream above makes its own.
    pub(super) fn of_transport(&self) -> bool {
        match self {
            Self::System(_) | Self::Below(..) => true,
            Self::Own(_) | Self::Panicked => false,
        }
    }

    /// Whether a read goes on to wait for input although this has ended the output, since its
    /// caller ends that wait.
    pub(super) fn is_waited_out(&self) -> bool {
        self.of_transport() && straumr_time::waits_past_loss()
    }

    /// One and the same, however often it is asked for.
    pub(super) fn error(&self) -> io::Error {
        match self {
            Self::Own(error) => error.clone().into_io(),
            Self::System(code) => io::Error::from_raw_os_error(*code),
            Self::Below(kind, error) => io::Error::new(*kind, TransportError(Arc::clone(error))),
            Self::Panicked => io::Error::other(Panicked),
        }
    }

    /// The transport's error itself, for when nobody can ask again. One that
    /// looks like an error of this TLS session stays wrapped.
    pub(super) fn into_original(self) -> io::Error {
        match self {
            Self::Below(kind, error) => match Arc::try_unwrap(error) {
                Ok(error) => unmistaken(error),
                Err(error) => io::Error::new(kind, TransportError(error)),
            },
            failure => failure.error(),
        }
    }
}

/// An error of the transport on its way out, wrapped if it would be taken for
/// one of this TLS session: the transport may be a TLS stream too.
pub(super) fn unmistaken(error: io::Error) -> io::Error {
    if !matches!(StreamFailure::of(&error), StreamFailure::Transport(_))
        || transport_error(&error).is_some()
    {
        io::Error::new(error.kind(), TransportError(Arc::new(error)))
    } else {
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_timeouts_keep_the_transport_cause() {
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let failed = Failure::terminal(io::Error::new(kind, "cause")).error();
            assert_eq!(failed.kind(), ErrorKind::ConnectionAborted);
            assert_eq!(transport_error(&failed).unwrap().kind(), kind);
            assert_eq!(Failure::input(kind.into()).error().kind(), kind);
            let over = straumr_time::over(kind.into());
            assert_eq!(over.kind(), failed.kind());
            assert_eq!(straumr_time::ended_by(&over).unwrap().kind(), kind);
        }
    }

    /// A stream that timed out below the transport, and a transport that did below a stream.
    #[test]
    fn either_wrapper_is_shown_inside_of_the_other() {
        let known = || io::Error::new(ErrorKind::TimedOut, Error::BadRecordMac);
        let secret = || io::Error::new(ErrorKind::TimedOut, "secret");
        for (below, ours) in [(known(), true), (secret(), false)] {
            let error = Failure::input(straumr_time::over(below)).error();
            let shown = std::format!("{error:?}");
            let (outer, inner) = shown.split_once("TransportError").unwrap();
            assert!(!outer.contains("Over") && inner.contains("Over"), "{shown}");
            assert_eq!(shown.contains("BadRecordMac"), ours, "{shown}");
            assert!(shown.contains("TimedOut") && !shown.contains("secret"));
        }
        for (below, ours) in [(known(), true), (secret(), false)] {
            let error = straumr_time::over(Failure::input(below).error());
            // Its own `Debug` knows no error of TLS. That is for whoever asks from above.
            assert!(!std::format!("{error:?}").contains("secret"));
            let shown = std::format!("{:?}", Shown::new(&error, crate::known));
            let (outer, inner) = shown.split_once("Over").unwrap();
            assert!(!outer.contains("TransportError"), "{shown}");
            assert!(inner.contains("TransportError"), "{shown}");
            assert_eq!(shown.contains("BadRecordMac"), ours, "{shown}");
            assert!(shown.contains("TimedOut") && !shown.contains("secret"));
        }
    }

    #[test]
    fn local_markers_belong_only_to_the_stream_that_created_them() {
        use straumr_diagnostics::TlsCause;
        assert_eq!(failure_cause(&Failure::Panicked.error()), TlsCause::Unknown);
        assert_eq!(failure_cause(&closed()), TlsCause::Closed);
        for error in [
            Failure::Panicked.error(),
            closed(),
            io::Error::other("transport"),
        ] {
            let expected = TlsCause::Transport(error.kind());
            assert_eq!(failure_cause(&Failure::input(error).error()), expected);
        }
    }

    #[test]
    fn a_code_is_repeated_and_survives_a_conversion() {
        // An arbitrary code for the round trip on every platform.
        let original = io::Error::from_raw_os_error(104);
        let kind = original.kind();
        let error = Failure::terminal(original).error();
        assert_eq!((error.kind(), error.raw_os_error()), (kind, Some(104)));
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
            Failure::input(below()).error(),
            Failure::terminal(below()).error(),
            Failure::input(below()).into_original(),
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
