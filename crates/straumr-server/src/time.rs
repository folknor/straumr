//! A stream cannot expire a budget. Only the driver knows its clock.
use crate::{Cancelled, tuning::PAUSE};
use std::{
    io, thread,
    time::{Duration, Instant},
};
pub(crate) use straumr_base::time::{Deadline, MAX_WAIT};

/// Combine limits created by a single server. The connection, poller and
/// mailboxes all inherit the same immutable clock from the server.
#[cfg(feature = "web")]
pub(crate) fn first(a: Deadline, b: Deadline) -> Deadline {
    a.earlier(b).expect("one server clock")
}

/// Resolve a fresh observation. The hall checks drain expiry before and
/// after the clock call. A reason already recorded by an outer timer remains
/// with that timer and is never re-arbitrated here.
pub(crate) fn budget(
    total: Deadline,
    observed: Result<(straumr_base::time::Reading, Deadline), Cancelled>,
) -> Result<(straumr_base::time::Reading, Deadline), Cancelled> {
    let (now, drain) = observed?;
    if total.passed(now).expect("one server clock") {
        return Err(Cancelled::ConnectionDeadline);
    }
    Ok((now, total.earlier(drain).expect("one connection clock")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Budget {
    Head,
    Idle,
    Body(crate::UploadLimit),
    Write,
    Linger,
    #[cfg(any(feature = "tls", all(feature = "web", feature = "tokio")))]
    Handshake,
    #[cfg(feature = "tls")]
    TlsRead,
    #[cfg(any(windows, test))]
    WakeSetup,
    #[cfg(feature = "web")]
    Source,
}

/// What ended an operation. Only Lost contains an error from the transport.
/// Sharing changes its owner without changing any control decision.
#[derive(Debug, Clone)]
pub(crate) enum Halt<E = straumr_base::IoCause> {
    Budget(Budget),
    CalledBack,
    Over(Cancelled),
    Lost(E),
}
#[derive(Clone, Copy)]
pub(crate) struct Wait(pub Deadline, pub Budget);
pub(crate) type Transfer<T> = Result<T, Halt>;
impl<E> From<Cancelled> for Halt<E> {
    fn from(r: Cancelled) -> Self {
        Self::Over(r)
    }
}
impl From<io::Error> for Halt {
    fn from(e: io::Error) -> Self {
        Self::Lost(e.into())
    }
}
impl From<io::ErrorKind> for Halt {
    fn from(k: io::ErrorKind) -> Self {
        Self::Lost(k.into())
    }
}
#[cfg(any(feature = "web", feature = "tls"))]
impl<E> Halt<E> {
    pub fn map<F>(self, f: impl FnOnce(E) -> F) -> Halt<F> {
        match self {
            Self::Budget(b) => Halt::Budget(b),
            Self::CalledBack => Halt::CalledBack,
            Self::Over(r) => Halt::Over(r),
            Self::Lost(e) => Halt::Lost(f(e)),
        }
    }
}
impl Halt {
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::Budget(_) => io::ErrorKind::TimedOut,
            Self::CalledBack => io::ErrorKind::ConnectionAborted,
            Self::Over(r) => r.kind(),
            Self::Lost(e) => e.kind(),
        }
    }
    pub fn into_error(self) -> io::Error {
        match self {
            #[cfg(feature = "web")]
            Self::Budget(Budget::Source) => {
                io::Error::new(io::ErrorKind::TimedOut, crate::failure::Silent)
            }
            Self::Budget(_) => expired(),
            Self::CalledBack => io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the server ended the connection",
            ),
            Self::Over(r) => r.into(),
            Self::Lost(e) => e.into_io(),
        }
    }
}
pub(crate) fn expired() -> io::Error {
    io::ErrorKind::TimedOut.into()
}

/// What the socket said, if a TLS stream reports that as its own failure. Whether two
/// sides have the error makes no difference, neither above TLS nor below it. This looks
/// through one TLS stream and no further: what another one says is that one's business.
///
/// It is for whoever asks what has happened. The kind can be one that was never
/// reported, such as `WouldBlock`, so nobody may take it for leave to try again.
pub(crate) fn said(error: &io::Error) -> &io::Error {
    use crate::failure::unshared;
    let error = unshared(error);
    #[cfg(feature = "tls")]
    if let Some(below) = straumr_tls::transport_error(error) {
        return unshared(below);
    }
    error
}

/// What is left until `end`, or the error for a budget that ran out.
pub(crate) fn left(
    end: Deadline,
    now: straumr_base::time::Reading,
    b: Budget,
) -> Transfer<straumr_base::time::Remaining> {
    if end.passed(now).expect("one server clock") {
        Err(Halt::Budget(b))
    } else {
        Ok(end.left(now).expect("one server clock"))
    }
}

/// How long to pause after a wait that came to nothing. One that took all it was allowed was a
/// wait, however short.
fn owed(allowed: Duration, took: Duration) -> Duration {
    PAUSE.min(allowed).saturating_sub(took)
}

#[cfg(any(feature = "h2", all(feature = "web", feature = "tokio")))]
/// A pending link has arranged a wake. An interruption needs another turn now.
pub(crate) enum Step<T> {
    Done(T),
    Interrupted,
}

#[cfg(any(feature = "h2", all(feature = "web", feature = "tokio")))]
pub(crate) fn step<T>(result: Result<T, impl Into<Halt>>) -> Transfer<Step<T>> {
    match result.map_err(Into::into) {
        Ok(t) => Ok(Step::Done(t)),
        Err(Halt::Lost(e)) if e.kind() == io::ErrorKind::Interrupted => Ok(Step::Interrupted),
        Err(halt) => Err(halt),
    }
}

pub(crate) enum Attempt<T> {
    Done(T),
    Interrupted,
    Blocked,
}
pub(crate) enum Retry {
    Interrupted,
    Blocked,
}
/// Raw nonblocking sockets and blocking::Stream agree here. TimedOut is final.
pub(crate) fn interrupted(error: &io::Error) -> bool {
    // A socket may have used its whole turn already. The driver still owns
    // the exchange and can resume it, just as after one interrupted call.
    use straumr_host::stream::{AfterRead, after_read};
    matches!(
        after_read(error),
        AfterRead::Interrupted | AfterRead::Deferred
    )
}

pub(crate) fn retryable(error: &io::Error) -> Option<Retry> {
    match error.kind() {
        _ if interrupted(error) => Some(Retry::Interrupted),
        io::ErrorKind::WouldBlock => Some(Retry::Blocked),
        _ => None,
    }
}
pub(crate) fn attempt<T>(result: io::Result<T>) -> Transfer<Attempt<T>> {
    match result {
        Ok(t) => Ok(Attempt::Done(t)),
        Err(e) => match retryable(&e) {
            Some(retry) => {
                straumr_base::panics::discard(e);
                Ok(match retry {
                    Retry::Interrupted => Attempt::Interrupted,
                    Retry::Blocked => Attempt::Blocked,
                })
            }
            None => Err(Halt::Lost(e.into())),
        },
    }
}

/// Call `op` with what `left` says, until it makes progress or fails. Only
/// [`WouldBlock`](io::ErrorKind::WouldBlock) and an interruption are asked
/// again, after another look at `left`, which knows the clock and whatever
/// else may end the wait. Waits come back early: they are capped, and timers
/// can fire ahead of the caller's clock.
#[cfg(any(test, feature = "web"))]
pub(crate) fn retry<T>(
    left: impl FnMut() -> Transfer<straumr_base::time::Remaining>,
    op: impl FnMut(straumr_base::time::Remaining) -> Transfer<Attempt<T>>,
) -> Transfer<T> {
    retry_in_steps(|| PAUSE, left, op)
}

/// [`retry`] for an `op` that waits for less than it is given: `step` says how long it may at the
/// moment. No pause is longer than that either, for the sake of what is looked at in between.
pub(crate) fn retry_in_steps<T>(
    mut step: impl FnMut() -> Duration,
    mut left: impl FnMut() -> Transfer<straumr_base::time::Remaining>,
    mut op: impl FnMut(straumr_base::time::Remaining) -> Transfer<Attempt<T>>,
) -> Transfer<T> {
    // A step can include a wait (once_ready), and this driver already gets
    // control back to check the budget on each interruption. A whole turn
    // of them earns the same pause as WouldBlock, never a failed exchange.
    let mut interrupted = 0;
    loop {
        let budget = left()?;
        // real-time: it is about a thread that would spin, whatever the clock says.
        let start = Instant::now();
        match op(budget)? {
            Attempt::Done(t) => return Ok(t),
            Attempt::Interrupted => {
                interrupted += 1;
                if interrupted < straumr_host::stream::Budget::LIMIT {
                    continue;
                }
            }
            Attempt::Blocked => {}
        }
        interrupted = 0;
        // real-time: as above.
        if !owed(step(), start.elapsed()).is_zero() {
            // By now less may be left, and by a clock of another pace much less. To ask
            // takes time too.
            let left = left()?;
            // real-time: as above.
            thread::sleep(left.capped(owed(step(), start.elapsed())));
        }
    }
}

/// A driver over an upgraded stream distinguishes an OS abort from a
/// cancellation or terminal timeout by its system code. TLS can hide
/// that code in either direction of the stream.
#[cfg(any(feature = "tls", feature = "web"))]
pub(crate) fn socket_abort(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::ConnectionAborted && error.raw_os_error().is_none() {
        let cause = said(&error);
        if cause.kind() == error.kind()
            && let Some(code) = cause.raw_os_error()
        {
            return io::Error::from_raw_os_error(code);
        }
    }
    error
}

/// An error as the application gets it that has taken a stream over. It takes
/// `TimedOut` and `WouldBlock` as a call to try again, so they are left to
/// the budgets it set itself, and to a read that ends early for a stop of the server. A
/// connection that is over says so by its kind.
#[cfg(any(feature = "tls", feature = "web"))]
pub(crate) fn for_application(halt: Halt) -> io::Error {
    match halt {
        Halt::Over(reason) => io::Error::new(io::ErrorKind::ConnectionAborted, reason),
        Halt::CalledBack => straumr_host::stream::recalled(),
        Halt::Budget(_) => expired(),
        Halt::Lost(error) => straumr_host::stream::over(socket_abort(error.into_io())),
    }
}

#[cfg(all(test, feature = "web"))]
pub(crate) fn cancelled(error: &io::Error) -> Option<Cancelled> {
    error.get_ref()?.downcast_ref().copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_waiting_is_tried_again() {
        for (kind, again) in [
            (io::ErrorKind::WouldBlock, true),
            (io::ErrorKind::Interrupted, true),
            (io::ErrorKind::TimedOut, false),
            (io::ErrorKind::ConnectionReset, false),
        ] {
            let mut calls = 0;
            let result = retry(
                || Ok(straumr_base::time::Remaining::Unlimited),
                |_| {
                    calls += 1;
                    attempt(if calls == 3 { Ok(()) } else { Err(kind.into()) })
                },
            );
            assert_eq!(result.is_ok(), again, "{kind:?}");
            assert_eq!(calls, if again { 3 } else { 1 }, "{kind:?}");
        }
    }

    #[test]
    fn a_turn_of_interruptions_earns_a_pause_and_another_try() {
        use straumr_base::time::Remaining;
        use straumr_host::stream::Budget as Turn;
        let tries = std::cell::Cell::new(0);
        let mut pauses = Vec::new();
        // One short of a turn, then a block, a whole turn and success.
        retry_in_steps(
            || {
                pauses.push(tries.get());
                Duration::ZERO
            },
            || Ok(Remaining::Unlimited),
            |_| {
                tries.set(tries.get() + 1);
                Ok(match tries.get() {
                    Turn::LIMIT => Attempt::Blocked,
                    n if n > 2 * Turn::LIMIT => Attempt::Done(()),
                    _ => Attempt::Interrupted,
                })
            },
        )
        .unwrap();
        pauses.dedup();
        assert_eq!(pauses, [Turn::LIMIT, 2 * Turn::LIMIT]);
    }

    #[test]
    fn the_budget_can_end_a_run_of_interruptions() {
        let mut tries = 0;
        let mut budgets = [straumr_base::time::Remaining::Unlimited; 2].into_iter();
        let result = retry(
            || budgets.next().ok_or(Halt::Budget(Budget::Write)),
            |_| {
                tries += 1;
                assert!(tries <= 2);
                Ok(Attempt::<()>::Interrupted)
            },
        );
        assert!(matches!(result, Err(Halt::Budget(Budget::Write))));
        assert_eq!(tries, 2);
    }

    #[test]
    fn a_stream_cannot_expire_a_budget() {
        for e in [expired(), Cancelled::Forced.into()] {
            assert!(matches!(attempt::<()>(Err(e)), Err(Halt::Lost(_))));
        }
    }

    #[test]
    fn the_budget_is_asked_for_before_every_try() {
        let mut budgets = [
            straumr_base::time::Remaining::Unlimited,
            straumr_base::time::Remaining::For(Duration::from_nanos(1)),
        ]
        .into_iter();
        let error = retry(
            || budgets.next().ok_or(Halt::Budget(Budget::Write)),
            |_| attempt(Err::<(), _>(io::ErrorKind::WouldBlock.into())),
        )
        .unwrap_err();
        assert!(matches!(error, Halt::Budget(Budget::Write)) && budgets.next().is_none());
    }

    #[test]
    fn a_wait_that_took_what_it_was_allowed_owes_no_pause() {
        let us = Duration::from_micros;
        for (allowed, took, pause) in [
            (Duration::MAX, us(0), us(1000)),
            (Duration::MAX, us(300), us(700)),
            (Duration::MAX, us(1000), us(0)),
            (us(200), us(50), us(150)),
            (us(200), us(200), us(0)),
            (us(0), us(0), us(0)),
        ] {
            assert_eq!(owed(allowed, took), pause, "{allowed:?} {took:?}");
        }
    }

    #[cfg(any(feature = "tls", feature = "web"))]
    #[test]
    fn the_application_tries_again_only_after_its_own_timeout() {
        assert_eq!(
            for_application(Halt::Budget(Budget::Write)).kind(),
            io::ErrorKind::TimedOut
        );
        let recalled = for_application(Halt::CalledBack);
        assert!(matches!(
            straumr_host::stream::after_read(&recalled),
            straumr_host::stream::AfterRead::Recalled
        ));
        let over = for_application(Cancelled::ConnectionDeadline.into());
        assert_eq!(over.kind(), io::ErrorKind::ConnectionAborted);
        assert!(over.get_ref().unwrap().is::<Cancelled>());
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
            let over = for_application(Halt::Lost(kind.into()));
            assert_eq!(over.kind(), io::ErrorKind::ConnectionAborted);
            let cause = std::error::Error::source(&over).unwrap();
            let cause = cause.downcast_ref::<io::Error>().unwrap();
            assert_eq!(cause.kind(), kind);
        }
        let reset = for_application(io::ErrorKind::ConnectionReset.into());
        assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);
    }
}
