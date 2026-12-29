//! Why a stream is over, kept so that every operation after it can say so.
//! `io::Error` is not `Clone`, and rebuilding one from its kind and text
//! would lose its cause.
//!
//! Only this module can set a [`Latch`], so whoever does ends the session with it once
//! the stream is over.
use super::{Goodbye, TlsStream};
use crate::tls::Error;
use alloc::sync::Arc;
use core::fmt;
use std::io::{self, ErrorKind};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use straumr_base::{Known, Shown, panics::contain};

/// The payload of an error that is about the transport under TLS. Its source
/// is what the transport said.
struct TransportError(Arc<io::Error>);

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match straumr_time::terminal_timeout(self.0.kind()) {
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
impl core::error::Error for Closed {}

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
    match Error::of(error) {
        Some(error) => TlsCause::Tls(error.diagnostic()),
        None => TlsCause::Transport(transport_error(error).unwrap_or(error).kind()),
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

/// The first failure of one direction. Nothing replaces or clears it.
#[derive(Default)]
pub(super) struct Latch(Option<Failure>);

impl Latch {
    /// Gives the first one.
    fn set(&mut self, failure: Failure) -> &Failure {
        self.0.get_or_insert(failure)
    }
    pub(super) fn is_set(&self) -> bool {
        self.0.is_some()
    }
    pub(super) fn check(&self) -> io::Result<()> {
        match &self.0 {
            Some(failure) => Err(failure.error()),
            None => Ok(()),
        }
    }
    pub(super) fn failure(&self) -> Option<&Failure> {
        self.0.as_ref()
    }
    pub(super) fn into_failure(self) -> Option<Failure> {
        self.0
    }
}

impl<S> TlsStream<S> {
    /// Status of inbound application data, independent of any failed write.
    pub fn read_status(&self) -> StreamDirection {
        if self.input.is_set() {
            StreamDirection::Failed
        } else if self.read_phase != super::ReadPhase::Delivering {
            StreamDirection::Closed
        } else {
            StreamDirection::Open
        }
    }

    /// Whether new application writes are allowed. A close may still need flushing.
    pub fn write_status(&self) -> StreamDirection {
        if self.output.is_set() {
            StreamDirection::Failed
        } else if !self.writes_open() {
            StreamDirection::Closed
        } else {
            StreamDirection::Open
        }
    }

    /// TLS itself failed: a step that stopped half way leaves nothing sound to
    /// resume, in either direction.
    pub(super) fn fail(&mut self, error: Error) -> io::Error {
        let failure = Failure::Own(error);
        self.output.set(failure.clone());
        self.end_input(failure)
    }
    /// No more input is taken in. The first failure stays, and is what this gives and every
    /// later operation repeats.
    pub(super) fn end_input(&mut self, failure: Failure) -> io::Error {
        let error = self.input.set(failure).error();
        self.forget_if_over();
        error
    }
    /// The caller can send no more. The first failure stays, and is what this gives and every
    /// later operation repeats.
    pub(super) fn end_output(&mut self, failure: Failure) -> io::Error {
        // Only a transport failure can leave the engine reading. In particular,
        // failing to seal a close_notify ends the session, even though failing
        // to deliver it leaves the read keys in place.
        if !failure.of_transport() && !self.conn.received_close_notify() {
            self.input.set(failure.clone());
        }
        let error = self.output.set(failure).error();
        self.forget_if_over();
        error
    }
    /// After a panic the transport is not used again in either direction. An end that
    /// the peer had already said needs no more input, and is still reached behind the data
    /// before it.
    pub(super) fn end_after_panic(&mut self) {
        self.end_output(Failure::Panicked);
    }
    /// Runs one call of an open blocking stream. If it panics, the stream has failed before
    /// the panic goes on: a write may have passed on a part of a record, and a read may have
    /// taken input that is lost with it.
    ///
    /// It goes around the whole call. The end drops things of the caller's, whose own
    /// panics can only be contained once the first one has been caught.
    ///
    /// Comparing reads and writes of one byte with and without this catch gave no reason to
    /// have a way around it for a read that finds its data decrypted.
    pub(super) fn unless_it_panics<T>(&mut self, call: impl FnOnce(&mut Self) -> T) -> T {
        // panic: goes on, once the stream has ended.
        match catch_unwind(AssertUnwindSafe(|| call(self))) {
            Ok(result) => result,
            Err(panic) => {
                self.end_after_panic();
                // panic: goes on.
                resume_unwind(panic)
            }
        }
    }
    /// Has the session forget its secrets once no record will be opened or sealed any more and
    /// something failed (RFC 8446 §6). To be called after everything that ends a direction: a
    /// failure, the peer's close_notify, ours.
    ///
    /// One direction alone is not enough: writes go on after a failed read, and input is
    /// taken after a failed write. After two goodbyes and no failure the session stays as
    /// it is, for an exporter.
    ///
    /// What the caller could read before can still be read, and records that were sealed can still be
    /// sent, such as our goodbye. An engine drops things of the caller's, and if one panics that is no reason to
    /// take the transport for lost.
    pub(super) fn forget_if_over(&mut self) {
        let failed = self.input.is_set() || self.output.is_set();
        let no_input = self.input.is_set() || self.conn.received_close_notify();
        let no_output = self.output.is_set() || self.goodbye == Goodbye::Said;
        if failed && no_input && no_output {
            contain(|| self.conn.forget());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use core::error::Error as _;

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

    #[test]
    fn a_failure_is_the_same_every_time_and_keeps_its_cause() {
        let mut latch = Latch::default();
        latch.set(Failure::terminal(io::Error::new(
            ErrorKind::TimedOut,
            "secret",
        )));
        latch.set(Failure::System(1));
        for _ in 0..2 {
            let error = latch.check().unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
            assert!(!std::format!("{error:?} {error}").contains("secret"));
            let said = transport_error(&error).unwrap();
            assert_eq!(said.kind(), ErrorKind::TimedOut);
            assert_eq!(said.to_string(), "secret");
            let source = error.source().unwrap().downcast_ref::<io::Error>();
            assert!(core::ptr::eq(source.unwrap(), said));
        }
        let failure = latch.into_failure().unwrap();
        assert_eq!(failure.into_original().kind(), ErrorKind::TimedOut);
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
