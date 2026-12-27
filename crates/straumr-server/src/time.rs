//! The server's side of a timeout. What one means is `straumr_time`'s to say.
//! This says whose it was, and what may be tried again.
//!
//! | Marker | When to use it |
//! | --- | --- |
//! | `Expired` | The driver's own wait ran out. Return `expired()` when an HTTP timeout response is still possible. |
//! | `WireTimeout` | The blocking TLS wire ran out of time inside a stream call. Only `handshake_error` converts this to `Expired` at the handshake boundary. |
//! | `Over` in `straumr_time` | A timeout ended the stream. Preserve the cause and prevent a retry of the same operation. |

use crate::Cancelled;
use std::{
    fmt, io, thread,
    time::{Duration, Instant},
};
pub(crate) use straumr_time::{Deadline, MAX_WAIT};

/// Default budget for a taken-over read and for either direction of a
/// standalone TLS stream. A web transport supplies its own write budget.
#[cfg(any(feature = "web", feature = "tls"))]
pub(crate) const TAKEN_OVER_TIMEOUT: Duration = MAX_WAIT;

/// Marks an error as a budget of the driver's that ran out on its own clock.
/// The system says [`TimedOut`](io::ErrorKind::TimedOut) too, of a connection
/// that is dead, and nobody is left there to answer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Expired;
impl fmt::Display for Expired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the time for it is up")
    }
}
impl std::error::Error for Expired where Self: Send + Sync + 'static {}

pub(crate) fn expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, Expired)
}

/// Only if `error` says so itself. It permits an answer, so an expiry that is
/// the cause of something else, as of a TLS stream that is over, does not count.
pub(crate) fn is_expired(error: &io::Error) -> bool {
    matches!(error.get_ref(), Some(cause) if cause.is::<Expired>())
}

/// An error that a stream has returned. No budget of its driver is behind that, whatever
/// it says: the driver looks at its own clock beside the calls. The mark of another
/// connection can still be on it, since errors with one reach the application, and a
/// stream of its own may pass them on. Such an error becomes the payload of one of the
/// same kind, which [`is_expired`] does not look into.
pub(crate) fn of_stream(error: io::Error) -> io::Error {
    if is_expired(&error) {
        io::Error::new(error.kind(), error)
    } else {
        error
    }
}

/// Why the server has cancelled the connection, if that is what `error` says or
/// what TLS passes on from the socket under it.
pub(crate) fn cancelled(error: &io::Error) -> Option<Cancelled> {
    said(error).get_ref()?.downcast_ref().copied()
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
pub(crate) fn left(end: Deadline, now: Instant) -> io::Result<Duration> {
    if end.passed(now) {
        Err(expired())
    } else {
        Ok(end.left(now))
    }
}

/// The least that a wait takes which comes to nothing, or a thread would spin. It is less than
/// the [`PACE`](straumr_time::sockets::PACE) of a bare socket, because here a wait can be over
/// early and for nothing with no fault of the stream: part of a TLS record has come, which nobody
/// is told, or a stream of the application waits in shorter steps than it may.
pub(crate) const PAUSE: Duration = Duration::from_millis(1);

/// How long to pause after a wait that came to nothing. One that took all it was allowed was a
/// wait, however short.
fn owed(allowed: Duration, took: Duration) -> Duration {
    PAUSE.min(allowed).saturating_sub(took)
}

/// Call `op` with what `left` says, until it makes progress or fails. Only
/// [`WouldBlock`](io::ErrorKind::WouldBlock) and an interruption are asked
/// again, after another look at `left`, which knows the clock and whatever
/// else may end the wait. Waits come back early: they are capped, and timers
/// can fire ahead of the caller's clock.
#[cfg(any(test, feature = "web"))]
pub(crate) fn retry<T>(
    left: impl FnMut() -> io::Result<Duration>,
    op: impl FnMut(Duration) -> io::Result<T>,
) -> io::Result<T> {
    retry_in_steps(|| Duration::MAX, left, op)
}

/// [`retry`] for an `op` that waits for less than it is given: `step` says how long it may at the
/// moment. No pause is longer than that either, for the sake of what is looked at in between.
pub(crate) fn retry_in_steps<T>(
    step: impl Fn() -> Duration,
    mut left: impl FnMut() -> io::Result<Duration>,
    mut op: impl FnMut(Duration) -> io::Result<T>,
) -> io::Result<T> {
    loop {
        let budget = left()?;
        // real-time: it is about a thread that would spin, whatever the clock says.
        let start = Instant::now();
        match op(budget) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                // real-time: as above.
                if !owed(step(), start.elapsed()).is_zero() {
                    // By now less may be left, and by a clock of another pace much less. To ask
                    // takes time too.
                    let left = left()?;
                    // real-time: as above.
                    thread::sleep(owed(step(), start.elapsed()).min(left));
                }
            }
            result => return result,
        }
    }
}

/// An error as the application gets it that has taken a stream over. It takes
/// `TimedOut` and `WouldBlock` as a call to try again, so they are left to
/// the budgets it set itself, and to a read that ends early for a stop of the server. A
/// connection that is over says so by its kind.
#[cfg(any(feature = "tls", feature = "web"))]
pub(crate) fn for_application(error: io::Error) -> io::Error {
    if let Some(reason) = cancelled(&error) {
        return io::Error::new(io::ErrorKind::ConnectionAborted, reason);
    }
    if is_expired(&error) || straumr_time::is_recalled(&error) {
        error
    } else {
        straumr_time::over(error)
    }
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
                || Ok(Duration::MAX),
                |_| {
                    calls += 1;
                    if calls == 3 { Ok(()) } else { Err(kind.into()) }
                },
            );
            assert_eq!(result.is_ok(), again, "{kind:?}");
            assert_eq!(calls, if again { 3 } else { 1 }, "{kind:?}");
        }
    }

    /// It is that of any stream that has timed out by itself then.
    #[test]
    fn no_budget_is_behind_what_a_stream_says() {
        let error = of_stream(expired());
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!is_expired(&error) && !crate::exchange::phase_timeout(&error));
        let original = error.get_ref().unwrap().downcast_ref::<io::Error>();
        assert!(is_expired(original.unwrap()));
        let reset = of_stream(io::Error::from_raw_os_error(2));
        assert_eq!(reset.raw_os_error(), Some(2));
    }

    #[test]
    fn the_budget_is_asked_for_before_every_try() {
        let mut budgets = [Duration::MAX, Duration::from_nanos(1)].into_iter();
        let error = retry(
            || budgets.next().ok_or_else(expired),
            |_| Err::<(), _>(io::ErrorKind::WouldBlock.into()),
        )
        .unwrap_err();
        assert!(is_expired(&error) && budgets.next().is_none());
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
        assert_eq!(for_application(expired()).kind(), io::ErrorKind::TimedOut);
        let recalled = for_application(straumr_time::recalled());
        assert!(straumr_time::is_recalled(&recalled));
        let over = for_application(Cancelled::ConnectionDeadline.into());
        assert_eq!(over.kind(), io::ErrorKind::ConnectionAborted);
        assert!(over.get_ref().unwrap().is::<Cancelled>());
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
            let over = for_application(kind.into());
            assert_eq!(over.kind(), io::ErrorKind::ConnectionAborted);
            let cause = std::error::Error::source(&over).unwrap();
            let cause = cause.downcast_ref::<io::Error>().unwrap();
            assert_eq!(cause.kind(), kind);
        }
        let reset = for_application(io::ErrorKind::ConnectionReset.into());
        assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);
    }
}
