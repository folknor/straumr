use crate::waits::{Deferred, News, NoRoom, Nothing, Recalled};
use std::{
    error::Error,
    fmt,
    io::{self, ErrorKind},
    task::{Context, Poll},
};
use straumr_base::{Known, Shown};

/// Report a failure of an operation that cannot be repeated. Preserve
/// TimedOut so callers can diagnose the timeout. Use [`over`] when even a
/// timeout would invite another attempt on a stream that has ended.
#[must_use]
pub fn lasting(kind: ErrorKind) -> ErrorKind {
    match kind {
        ErrorKind::WouldBlock | ErrorKind::Interrupted => ErrorKind::Other,
        kind => kind,
    }
}

/// What is said of a stream that a timeout has ended, in place of the timeout.
struct Over(std::sync::Arc<io::Error>, Option<std::any::TypeId>);

/// An error retained by a failed direction. Only final timeouts change kind.
/// Repeated reports share the original, including any operating system code.
#[derive(Clone)]
pub struct Terminal(std::sync::Arc<io::Error>);
impl Terminal {
    pub fn new(error: io::Error) -> Self {
        Self(std::sync::Arc::new(error))
    }
    pub fn into_original(self) -> std::sync::Arc<io::Error> {
        self.0
    }
    pub fn original(&self) -> &io::Error {
        &self.0
    }
    pub fn reported_by<T: 'static>(error: &io::Error) -> Option<&io::Error> {
        let Over(error, tag) = error.get_ref()?.downcast_ref()?;
        (*tag == Some(std::any::TypeId::of::<T>())).then_some(error)
    }
    pub fn report<T: 'static>(
        &self,
        wrap: impl FnOnce(std::sync::Arc<io::Error>) -> io::Error,
    ) -> io::Error {
        match terminal_timeout(self.0.kind()) {
            Some(kind) => io::Error::new(
                kind,
                Over(
                    std::sync::Arc::clone(&self.0),
                    Some(std::any::TypeId::of::<T>()),
                ),
            ),
            None => wrap(std::sync::Arc::clone(&self.0)),
        }
    }
}

/// Whether a timeout ended this call or the stream beneath it.
pub fn timed_out(error: &io::Error) -> bool {
    terminal_timeout(error.kind()).is_some() || ended_by(error).is_some()
}

/// Blocking reads can resume after a timeout. A timed out write can have
/// lost an unknown suffix. A polled transport signals waiting with Pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    Input,
    Room,
    Deferred,
    Final,
}

/// Whether the system itself says that the connection is dead, such as after unanswered
/// keepalive probes. On Unix the timeout of a socket is `WouldBlock`, so `TimedOut` with a code of
/// the system is never that. It is told once, and the next read says that the input has ended.
/// Windows has one code for both.
fn died(error: &io::Error) -> bool {
    cfg!(unix) && error.kind() == ErrorKind::TimedOut && error.raw_os_error().is_some()
}

pub fn blocking_retry(error: &io::Error, way: crate::Way) -> Retry {
    if died(error) {
        return Retry::Final;
    }
    match (error.kind(), way) {
        (ErrorKind::WouldBlock | ErrorKind::TimedOut, crate::Way::Read) => Retry::Input,
        (ErrorKind::WouldBlock, crate::Way::Write) => Retry::Room,
        _ if crate::is_deferred(error) => Retry::Deferred,
        _ => Retry::Final,
    }
}

impl fmt::Display for Over {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the stream timed out and is over")
    }
}

impl fmt::Debug for Over {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Shown::new(self, known).fmt(f)
    }
}

impl Error for Over
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.0)
    }
}

/// The errors of this crate, for the [`Shown`] of those above it.
#[doc(hidden)]
pub fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
    if let Some(Over(source, _)) = error.downcast_ref() {
        return Some(Known::Around("Over", source));
    }
    #[cfg(feature = "socket")]
    if let Some(setup) = error.downcast_ref::<crate::sockets::SetupError>() {
        return Some(Known::At("SetupError", &setup.stage, &setup.cause));
    }
    straumr_base::plain!(error; Deferred, News, NoRoom, Nothing, Recalled)
        .or_else(|| straumr_base::known(error))
}

/// Replacement kind when a timeout ends a stream for good. The wrapper
/// retains the cause, which may have its own transport-specific payload.
#[must_use]
pub fn terminal_timeout(kind: ErrorKind) -> Option<ErrorKind> {
    match kind {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => Some(ErrorKind::ConnectionAborted),
        _ => None,
    }
}

/// The error of a stream that is over. To whoever reads or writes, `TimedOut`
/// and `WouldBlock` say that the same call can be made again. Here it cannot,
/// so either becomes [`ConnectionAborted`](ErrorKind::ConnectionAborted), with
/// the original as its source. Any other error is returned as it is.
///
/// ```
/// use std::{error::Error, io};
///
/// let over = straumr_time::over(io::ErrorKind::TimedOut.into());
/// assert_eq!(over.kind(), io::ErrorKind::ConnectionAborted);
/// let original = over.source().unwrap().downcast_ref::<io::Error>();
/// assert_eq!(original.unwrap().kind(), io::ErrorKind::TimedOut);
///
/// let reset = straumr_time::over(io::ErrorKind::ConnectionReset.into());
/// assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);
/// ```
#[must_use]
pub fn over(error: io::Error) -> io::Error {
    match terminal_timeout(error.kind()) {
        Some(kind) => io::Error::new(kind, Over(std::sync::Arc::new(error), None)),
        None => error,
    }
}

/// The timeout that [`over`] put behind `error`, if that made it. `Debug` of
/// such an error shows nothing that a payload of the timeout may quote.
///
/// ```
/// use std::io::{Error, ErrorKind};
///
/// let over = straumr_time::over(ErrorKind::TimedOut.into());
/// assert_eq!(straumr_time::ended_by(&over).unwrap().kind(), ErrorKind::TimedOut);
/// assert!(straumr_time::ended_by(&Error::other(over)).is_none(), "not further down");
/// ```
#[must_use]
pub fn ended_by(error: &io::Error) -> Option<&io::Error> {
    let over = error.get_ref()?.downcast_ref::<Over>()?;
    Some(&over.0)
}

/// The result of polling anything that can be interrupted, whose call is then made again at
/// the next poll. That one is asked for here, so timers and other tasks have their turn first,
/// also if every call is interrupted. Any other result is returned as it is.
///
/// This `Pending` does not say that there was nothing. Whoever concludes something from that,
/// such as that the peer is silent, polls through [`ask`](crate::ask), which tells the two apart.
pub fn poll_again<T>(result: Poll<io::Result<T>>, cx: &Context<'_>) -> Poll<io::Result<T>> {
    match result {
        Poll::Ready(Err(error)) if error.kind() == ErrorKind::Interrupted => {
            straumr_base::panics::discard(error);
            crate::come_again(cx)
        }
        other => other,
    }
}

/// The result of polling a stream whose only wait is [`Poll::Pending`]: an interrupted call
/// is made again as in [`poll_again`], and a timeout returned by the stream itself is final, as
/// in [`over`].
pub fn poll_stream<T>(result: Poll<io::Result<T>>, cx: &Context<'_>) -> Poll<io::Result<T>> {
    poll_again(result, cx).map_err(over)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Wake, Waker},
    };

    #[test]
    fn a_payload_of_the_timeout_is_not_shown() {
        let shown = |error| {
            let over = over(error);
            (
                format!("{:?}", Shown::new(&over, known)),
                format!("{over:?}"),
            )
        };
        let (rule, own) = shown(ErrorKind::TimedOut.into());
        assert_eq!(rule, own);
        assert!(
            own.ends_with("error: Over { source: Kind(TimedOut) } }"),
            "{own}"
        );
        let quotes = io::Error::new(ErrorKind::TimedOut, "hunter2");
        let (rule, own) = shown(quotes);
        assert_eq!(rule, own);
        let source = "Over { source: Custom { kind: TimedOut, .. } }";
        assert!(own.contains(source), "{own}");
    }

    #[test]
    fn lasting_preserves_a_timeout() {
        assert_eq!(lasting(ErrorKind::TimedOut), ErrorKind::TimedOut);
        assert_eq!(lasting(ErrorKind::Interrupted), ErrorKind::Other);
        assert_eq!(lasting(ErrorKind::WouldBlock), ErrorKind::Other);
    }

    #[test]
    fn a_connection_that_the_system_gave_up_is_no_silence() {
        use crate::Way::{Read, Write};
        let timeout = || io::Error::from(ErrorKind::TimedOut);
        assert_eq!(blocking_retry(&timeout(), Read), Retry::Input);
        assert_eq!(blocking_retry(&timeout(), Write), Retry::Final);
        assert_eq!(blocking_retry(&crate::recalled(), Read), Retry::Input);
        for way in [Read, Write] {
            assert_eq!(
                blocking_retry(&crate::deferred(), way),
                Retry::Deferred,
                "{way:?}"
            );
        }
        #[cfg(all(unix, feature = "socket"))]
        {
            use rustix::io::Errno;
            let dead = io::Error::from(Errno::TIMEDOUT);
            assert_eq!(dead.kind(), ErrorKind::TimedOut);
            assert_eq!(blocking_retry(&dead, Read), Retry::Final);
            let quiet = io::Error::from(Errno::AGAIN);
            assert_eq!(blocking_retry(&quiet, Read), Retry::Input);
            assert_eq!(blocking_retry(&quiet, Write), Retry::Room);
        }
    }

    #[test]
    fn an_interrupted_errors_destructor_cannot_cancel_the_retry() {
        #[derive(Debug)]
        struct Interrupted;
        impl std::fmt::Display for Interrupted {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("interrupted")
            }
        }
        impl std::error::Error for Interrupted {}
        impl Drop for Interrupted {
            fn drop(&mut self) {
                crate::say_loss(|| ErrorKind::BrokenPipe.into());
                panic!("interrupted error dropped");
            }
        }
        let mut cx = Context::from_waker(Waker::noop());
        let (asked, loss) = crate::ask_past_loss(&mut cx, |cx| {
            let error = io::Error::new(ErrorKind::Interrupted, Interrupted);
            poll_again::<()>(Poll::Ready(Err(error)), cx)
        });
        assert!(matches!(asked, crate::Asked::PutOff));
        assert!(loss.is_none());
    }

    #[test]
    fn only_an_interrupted_poll_asks_for_a_retry() {
        struct Notified(AtomicBool);
        impl Wake for Notified {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let notified = Arc::new(Notified(AtomicBool::new(false)));
        let wake = Waker::from(Arc::clone(&notified));
        let cx = Context::from_waker(&wake);
        let fail = |kind: ErrorKind| poll_stream::<()>(Poll::Ready(Err(kind.into())), &cx);
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let Poll::Ready(Err(error)) = fail(kind) else {
                panic!("expected terminal error")
            };
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
            assert_eq!(
                error
                    .source()
                    .unwrap()
                    .downcast_ref::<io::Error>()
                    .unwrap()
                    .kind(),
                kind
            );
        }
        let timeout = poll_again::<()>(Poll::Ready(Err(ErrorKind::TimedOut.into())), &cx);
        assert!(matches!(timeout, Poll::Ready(Err(e)) if e.kind() == ErrorKind::TimedOut));
        assert!(!notified.0.load(Ordering::Relaxed));
        assert!(fail(ErrorKind::Interrupted).is_pending());
        assert!(notified.0.load(Ordering::Relaxed));
    }
}
