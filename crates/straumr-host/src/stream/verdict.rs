use super::bounds::Mark;
use std::{
    error::Error,
    fmt,
    io::{self, ErrorKind},
    task::{Context, Poll},
};
use straumr_base::{Shown, ids::TransportId};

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
struct Over(straumr_base::Shared<io::Error>, Option<std::any::TypeId>);

/// An error retained by a failed direction. Only final timeouts change kind.
/// Repeated reports share the original, including any operating system code.
#[derive(Clone)]
pub struct Terminal(straumr_base::Shared<io::Error>);
impl Terminal {
    pub fn new(error: io::Error) -> Self {
        Self(error.into())
    }
    pub fn into_original(self) -> straumr_base::Shared<io::Error> {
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
        wrap: impl FnOnce(straumr_base::Shared<io::Error>) -> io::Error,
    ) -> io::Error {
        match terminal_timeout(self.0.kind()) {
            Some(kind) => io::Error::new(
                kind,
                Over(self.0.clone(), Some(std::any::TypeId::of::<T>())),
            ),
            None => wrap(self.0.clone()),
        }
    }
}

/// Whether a timeout ended this call or the stream beneath it.
pub fn timed_out(error: &io::Error) -> bool {
    terminal_timeout(error.kind()).is_some() || ended_by(error).is_some()
}

/// Whether the system itself says that the connection is dead, such as after unanswered
/// keepalive probes. On Unix the timeout of a socket is `WouldBlock`, so `TimedOut` with a code of
/// the system is never that. It is told once, and the next read says that the input has ended.
/// Windows has one code for both.
fn died(error: &io::Error) -> bool {
    cfg!(unix) && error.kind() == ErrorKind::TimedOut && error.raw_os_error().is_some()
}

/// What the error of a read lets its caller do. The error is the direct result of a stream that
/// blocks, or that says `WouldBlock` in place of that. To a stream that is polled only
/// `Pending` is a wait, see [`poll_stream`].
///
/// Closed on purpose, and without `==`: whoever drives a stream has to deal with every answer, and
/// a new one is to stop the build of each driver that has not thought about it.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub enum AfterRead {
    /// The call was cut short and says nothing. Make it again at once, for a turn at most.
    Interrupted,
    /// The same call can be made again when there may be input. The stream found none in its time,
    /// or could not look because its own output had no room and its transport cannot say so.
    NotReady,
    /// A whole turn was cut short, and nobody knows whether there is input. Give control back, and
    /// make the call again on a later turn. See [`deferred`].
    Deferred,
    /// Hand it to the caller at once. It is no silence of the peer. See [`recalled`].
    Recalled,
    /// The read was given up only to tell that output was lost. That says nothing about the input,
    /// nor that any time has passed. See [`news_of_loss`].
    NewsOfLoss,
    /// This direction is over.
    Final,
}

/// As [`AfterRead`] for a write, a flush or the end of the output. A timeout other than
/// `WouldBlock` is final here, since an unknown part can be out.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub enum AfterWrite {
    /// The call was cut short and says nothing. Make it again at once, for a turn at most.
    Interrupted,
    /// Nothing was taken. The same call can be made again when there may be room.
    NoRoom,
    /// As [`AfterRead::Deferred`].
    Deferred,
    /// This direction is over.
    Final,
}

/// Judges the error that a read has returned. Only the error itself counts, and none that is its
/// cause.
pub fn after_read(error: &io::Error) -> AfterRead {
    if is::<Deferred>(error) {
        AfterRead::Deferred
    } else if is::<Recalled>(error) {
        AfterRead::Recalled
    } else if is::<News>(error) {
        AfterRead::NewsOfLoss
    } else if died(error) {
        AfterRead::Final
    } else {
        match error.kind() {
            ErrorKind::Interrupted => AfterRead::Interrupted,
            ErrorKind::WouldBlock | ErrorKind::TimedOut => AfterRead::NotReady,
            _ => AfterRead::Final,
        }
    }
}

/// As [`after_read`] for a write, a flush or the end of the output.
pub fn after_write(error: &io::Error) -> AfterWrite {
    if is::<Deferred>(error) {
        return AfterWrite::Deferred;
    }
    match error.kind() {
        ErrorKind::Interrupted => AfterWrite::Interrupted,
        ErrorKind::WouldBlock => AfterWrite::NoRoom,
        _ => AfterWrite::Final,
    }
}

/// The error of a stream that is over, whatever the error says. [`after_read`] and [`after_write`]
/// give `Final` for the result. Use it where an answer that was final to one interface becomes the
/// result of another, or the marks of a stream below would grant a call that nobody can make.
///
/// A timeout becomes what [`over`] makes of it. A deferral or an interruption becomes `Other` with
/// the original as its source, since no time has run out. Any other error is returned as it is.
///
/// ```
/// use straumr_host::stream::{AfterRead, after_read, conclude, deferred, ended_by};
///
/// let error = conclude(deferred());
/// assert!(matches!(after_read(&error), AfterRead::Final));
/// assert!(ended_by(&error).is_none(), "no timeout");
/// ```
#[must_use]
pub fn conclude(error: io::Error) -> io::Error {
    let error = over(error);
    // Somebody can have put the payload of a mark into an error of another kind.
    match (after_read(&error), after_write(&error)) {
        (AfterRead::Final, AfterWrite::Final) => error,
        _ => io::Error::other(Concluded(error.into())),
    }
}

/// What [`conclude`] puts around an error that was no timeout.
struct Concluded(straumr_base::IoCause);

/// Both final classifications retain the system cause. Only Over is a timeout.
pub(crate) fn original_failure(error: &io::Error) -> Option<&io::Error> {
    ended_by(error).or_else(|| {
        let concluded = error.get_ref()?.downcast_ref::<Concluded>()?;
        Some(&*concluded.0)
    })
}

impl fmt::Display for Concluded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the call was given up and cannot be made again")
    }
}

impl fmt::Debug for Concluded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Concluded")
            .field("source", &self.0)
            .finish()
    }
}

impl Error for Concluded
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.0)
    }
}
impl straumr_base::QuotesNobody for Concluded {}

pub(crate) fn is<T: Error + 'static>(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn Error + Send + Sync>::is::<T>)
}

impl fmt::Display for Over {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the stream timed out and is over")
    }
}

impl fmt::Debug for Over {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Over")
            .field("source", &Shown::new(&*self.0))
            .finish()
    }
}

impl Error for Over
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.0)
    }
}
impl straumr_base::QuotesNobody for Over {}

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
/// let over = straumr_host::stream::over(io::ErrorKind::TimedOut.into());
/// assert_eq!(over.kind(), io::ErrorKind::ConnectionAborted);
/// let original = over.source().unwrap().downcast_ref::<io::Error>();
/// assert_eq!(original.unwrap().kind(), io::ErrorKind::TimedOut);
///
/// let reset = straumr_host::stream::over(io::ErrorKind::ConnectionReset.into());
/// assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);
/// ```
#[must_use]
pub fn over(error: io::Error) -> io::Error {
    match terminal_timeout(error.kind()) {
        Some(kind) => io::Error::new(kind, Over(error.into(), None)),
        None => error,
    }
}

/// The timeout that [`over`] put behind `error`, if that made it. `Debug` of
/// such an error shows nothing that a payload of the timeout may quote.
///
/// ```
/// use std::io::{Error, ErrorKind};
///
/// let over = straumr_host::stream::over(ErrorKind::TimedOut.into());
/// assert_eq!(straumr_host::stream::ended_by(&over).unwrap().kind(), ErrorKind::TimedOut);
/// assert!(straumr_host::stream::ended_by(&Error::other(over)).is_none(), "not further down");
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
/// such as that the peer is silent, polls through [`ask`](crate::stream::ask), which tells the two apart.
pub fn poll_again<T>(result: Poll<io::Result<T>>, cx: &Context<'_>) -> Poll<io::Result<T>> {
    match result {
        Poll::Ready(Err(error)) if error.kind() == ErrorKind::Interrupted => {
            straumr_base::panics::discard(error);
            crate::stream::come_again(cx)
        }
        other => other,
    }
}

/// The result of polling a stream whose only wait is [`Poll::Pending`]: an interrupted call
/// is made again as in [`poll_again`], and any other error is final, as in [`conclude`]: also a
/// timeout or a deferral that the stream returns itself.
pub fn poll_stream<T>(result: Poll<io::Result<T>>, cx: &Context<'_>) -> Poll<io::Result<T>> {
    poll_again(result, cx).map_err(conclude)
}

pub(crate) struct NoRoom(pub(crate) TransportId, pub(crate) Option<Mark>);

impl fmt::Display for NoRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("there was no room to write in time")
    }
}

impl fmt::Debug for NoRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoRoom")
    }
}

impl std::error::Error for NoRoom
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for NoRoom {}

/// The payload of a read that a bound has ended.
#[derive(Debug)]
pub(crate) struct Nothing(Mark);

impl fmt::Display for Nothing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("nothing has come in time")
    }
}

impl std::error::Error for Nothing
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Nothing {}

pub(crate) fn nothing(mark: Option<Mark>) -> io::Error {
    match mark {
        Some(mark) => io::Error::new(ErrorKind::WouldBlock, Nothing(mark)),
        None => ErrorKind::WouldBlock.into(),
    }
}

/// The payload of [`news_of_loss`](crate::stream::news_of_loss).
#[derive(Debug)]
pub(crate) struct News(Option<Mark>);

impl fmt::Display for News {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the read was given up to tell that output was lost")
    }
}

impl std::error::Error for News
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for News {}

pub(crate) fn news(mark: Option<Mark>) -> io::Error {
    io::Error::new(ErrorKind::WouldBlock, News(mark))
}

#[derive(Debug)]
pub(crate) struct Deferred;

impl fmt::Display for Deferred {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("all attempts were interrupted or deferred")
    }
}

impl std::error::Error for Deferred
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Deferred {}

/// A bounded series of attempts ended without establishing readiness.
/// Return control to the caller. It can resume the operation on a later
/// turn. Using `Other` prevents automatic retries by `read_exact` and friends.
///
/// ```
/// use straumr_host::stream::{AfterRead, AfterWrite, after_read, after_write, deferred};
/// assert!(matches!(after_read(&deferred()), AfterRead::Deferred));
/// assert!(matches!(after_write(&deferred()), AfterWrite::Deferred));
/// assert!(matches!(after_read(&std::io::ErrorKind::Other.into()), AfterRead::Final));
/// ```
#[must_use]
pub fn deferred() -> io::Error {
    io::Error::other(Deferred)
}

/// The payload of [`recalled`].
#[derive(Debug)]
pub(crate) struct Recalled;

impl fmt::Display for Recalled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the call was ended for whoever made it to look up")
    }
}

impl std::error::Error for Recalled
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Recalled {}

/// The [`TimedOut`](ErrorKind::TimedOut) of a read that a transport ends early for a reason of
/// its own, such as a server that stops. The stream is as usable as before, and the call can be
/// made again.
///
/// Unlike a timeout it says nothing about the peer: there may be input that nobody has looked
/// for. So a driver that judges the silence of its peer must not take it for that. It returns to
/// its caller at once, out of an [`exchange`](crate::stream::exchange) too, whose step is then
/// [`Done`](crate::stream::Step::Done). A transport may say it once only, so whoever swallows it takes
/// the news from the application.
///
/// ```
/// use std::io::ErrorKind;
/// use straumr_host::stream::{AfterRead, after_read};
///
/// let error = straumr_host::stream::recalled();
/// assert_eq!(error.kind(), ErrorKind::TimedOut);
/// assert!(matches!(after_read(&error), AfterRead::Recalled));
/// assert!(matches!(after_read(&ErrorKind::TimedOut.into()), AfterRead::NotReady));
/// ```
#[must_use]
pub fn recalled() -> io::Error {
    io::Error::new(ErrorKind::TimedOut, Recalled)
}

pub(crate) fn marked(error: &io::Error) -> Option<&Mark> {
    let payload = error.get_ref()?;
    match payload.downcast_ref() {
        Some(NoRoom(_, mark)) => mark.as_ref(),
        None => match payload.downcast_ref() {
            Some(News(mark)) => mark.as_ref(),
            None => payload.downcast_ref().map(|Nothing(mark)| mark),
        },
    }
}

pub(crate) fn transport(error: &io::Error) -> Option<TransportId> {
    let NoRoom(waits, _) = error.get_ref()?.downcast_ref()?;
    Some(*waits)
}

/// For a blocking stream that has [said](crate::stream::say_loss) a loss and would now wait for input: what to
/// return in place of that, if the caller reads only [until a loss](crate::stream::read_until_loss). It is a
/// [`WouldBlock`](io::ErrorKind::WouldBlock) that [`after_read`] knows as [`AfterRead::NewsOfLoss`], so every layer in
/// between hands it on, and the read can be made again. What was read is never given up for it.
///
/// A transport that has waited gives [`TransportWaits::news_of_loss`](crate::stream::transport::TransportWaits::news_of_loss),
/// so that the timeout of the read goes on.
#[must_use]
pub fn news_of_loss() -> Option<io::Error> {
    super::loss::is_news().then(|| news(None))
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
            (format!("{:?}", Shown::new(&over)), format!("{over:?}"))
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

    fn every_mark() -> [(io::Error, AfterRead, AfterWrite); 9] {
        use {AfterRead as R, AfterWrite as W};
        let no_room = || crate::stream::transport::TransportWaits::default().no_room();
        [
            (
                ErrorKind::Interrupted.into(),
                R::Interrupted,
                W::Interrupted,
            ),
            (ErrorKind::WouldBlock.into(), R::NotReady, W::NoRoom),
            (no_room(), R::NotReady, W::NoRoom),
            (ErrorKind::TimedOut.into(), R::NotReady, W::Final),
            (deferred(), R::Deferred, W::Deferred),
            (recalled(), R::Recalled, W::Final),
            (super::news(None), R::NewsOfLoss, W::NoRoom),
            (ErrorKind::BrokenPipe.into(), R::Final, W::Final),
            (over(ErrorKind::TimedOut.into()), R::Final, W::Final),
        ]
    }

    fn same<T: fmt::Debug>(found: T, expected: T, error: &io::Error) {
        assert_eq!(format!("{found:?}"), format!("{expected:?}"), "{error:?}");
    }

    #[test]
    fn each_mark_has_its_own_answer_and_only_at_the_top() {
        for (error, read, write) in every_mark() {
            same(after_read(&error), read, &error);
            same(after_write(&error), write, &error);
            let wrapped = io::Error::other(error);
            same(after_read(&wrapped), AfterRead::Final, &wrapped);
            same(after_write(&wrapped), AfterWrite::Final, &wrapped);
        }
    }

    #[test]
    fn nothing_that_is_concluded_can_go_on() {
        for (error, ..) in every_mark() {
            let kind = error.kind();
            let timeout = terminal_timeout(kind).is_some();
            let ended = timeout || ended_by(&error).is_some();
            let error = conclude(error);
            same(after_read(&error), AfterRead::Final, &error);
            same(after_write(&error), AfterWrite::Final, &error);
            assert_eq!(timed_out(&error), ended, "{error:?}");
            let again = conclude(error);
            let source = again.get_ref().and_then(Error::source);
            let source = source.and_then(|e| e.downcast_ref::<io::Error>());
            assert_eq!(
                source.map_or(again.kind(), io::Error::kind),
                if kind == ErrorKind::ConnectionAborted {
                    ErrorKind::TimedOut
                } else {
                    kind
                }
            );
        }
    }

    #[test]
    fn a_mark_in_an_error_of_another_kind_is_concluded_too() {
        for mark in [deferred, recalled, || super::news(None)] {
            for kind in [ErrorKind::Other, ErrorKind::BrokenPipe] {
                let payload = mark().into_inner().unwrap();
                let error = conclude(io::Error::new(kind, payload));
                same(after_read(&error), AfterRead::Final, &error);
                same(after_write(&error), AfterWrite::Final, &error);
            }
        }
    }

    /// Nobody may take it for silence or for want of room, and it can be told from any other error.
    #[test]
    fn a_thread_without_scopes_ends_the_call() {
        let error = io::Error::from(crate::stream::NoWaitScope);
        same(after_read(&error), AfterRead::Final, &error);
        same(after_write(&error), AfterWrite::Final, &error);
        assert!(!timed_out(&error));
        assert!(is::<crate::stream::NoWaitScope>(&conclude(error)));
    }

    /// The system says so once, and on Windows the same code can be a timeout.
    #[cfg(all(unix, feature = "socket"))]
    #[test]
    fn a_connection_that_the_system_gave_up_is_no_silence() {
        use rustix::io::Errno;
        let dead = io::Error::from(Errno::TIMEDOUT);
        assert_eq!(dead.kind(), ErrorKind::TimedOut);
        same(after_read(&dead), AfterRead::Final, &dead);
        let quiet = io::Error::from(Errno::AGAIN);
        same(after_read(&quiet), AfterRead::NotReady, &quiet);
        same(after_write(&quiet), AfterWrite::NoRoom, &quiet);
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
                crate::stream::say_loss(|| ErrorKind::BrokenPipe.into());
                panic!("interrupted error dropped");
            }
        }
        let mut cx = Context::from_waker(Waker::noop());
        let (asked, loss) = crate::stream::ask_past_loss(&mut cx, |cx| {
            let error = io::Error::new(ErrorKind::Interrupted, Interrupted);
            poll_again::<()>(Poll::Ready(Err(error)), cx)
        });
        assert!(matches!(asked, crate::stream::Asked::PutOff));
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
