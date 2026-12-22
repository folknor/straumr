//! The server's side of a timeout. What one means is `straumr_time`'s to say.
//! This says whose it was, and what may be tried again.
use std::{
    fmt, io, thread,
    time::{Duration, Instant},
};
pub(crate) use straumr_time::{Deadline, MAX_WAIT};

/// Marks an error as a budget of the driver's that ran out on its own clock.
/// The system says [`TimedOut`](io::ErrorKind::TimedOut) too, of a connection
/// that is dead, and nobody is left there to answer.
#[derive(Debug)]
struct Expired;
impl fmt::Display for Expired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the time for it is up")
    }
}
impl std::error::Error for Expired {}

pub(crate) fn expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, Expired)
}

pub(crate) fn is_expired(error: &io::Error) -> bool {
    matches!(error.get_ref(), Some(cause) if cause.is::<Expired>())
}

/// What is left until `end`, or the error for a budget that ran out.
pub(crate) fn left(end: Deadline, now: Instant) -> io::Result<Duration> {
    if end.passed(now) {
        Err(expired())
    } else {
        Ok(end.left(now))
    }
}

/// Call `op` with what `left` says, until it makes progress or fails. Only
/// [`WouldBlock`](io::ErrorKind::WouldBlock) and an interruption are asked
/// again, after another look at `left`, which knows the clock and whatever
/// else may end the wait. Waits come back early: they are capped, and timers
/// can fire ahead of the caller's clock.
pub(crate) fn retry<T>(
    mut left: impl FnMut() -> io::Result<Duration>,
    mut op: impl FnMut(Duration) -> io::Result<T>,
) -> io::Result<T> {
    // For a stream that says it has to wait and does not.
    const PAUSE: Duration = Duration::from_millis(1);
    loop {
        let budget = left()?;
        let start = Instant::now();
        match op(budget) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if start.elapsed() < PAUSE {
                    thread::sleep(PAUSE.min(budget));
                }
            }
            result => return result,
        }
    }
}

/// An error as the application gets it that has taken a stream over. It takes
/// `TimedOut` and `WouldBlock` as a call to try again, so they are left to
/// the budgets it set itself. A connection that is over says so by its kind.
#[cfg(any(feature = "tls", feature = "web"))]
pub(crate) fn for_application(error: io::Error) -> io::Error {
    use crate::blocking::Cancelled;
    if let Some(reason) = error.get_ref().and_then(|e| e.downcast_ref::<Cancelled>()) {
        return io::Error::new(io::ErrorKind::ConnectionAborted, *reason);
    }
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock if !is_expired(&error) => {
            io::Error::new(io::ErrorKind::ConnectionAborted, error)
        }
        _ => error,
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

    #[cfg(any(feature = "tls", feature = "web"))]
    #[test]
    fn the_application_tries_again_only_after_its_own_timeout() {
        use crate::blocking::Cancelled;
        assert_eq!(for_application(expired()).kind(), io::ErrorKind::TimedOut);
        let over = for_application(Cancelled::ConnectionDeadline.into());
        assert_eq!(over.kind(), io::ErrorKind::ConnectionAborted);
        assert!(over.get_ref().unwrap().is::<Cancelled>());
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
            let over = for_application(kind.into());
            assert_eq!(over.kind(), io::ErrorKind::ConnectionAborted);
        }
        let reset = for_application(io::ErrorKind::ConnectionReset.into());
        assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);
    }
}
