//! Deadline precedence for connection steps and completed calls.
use super::*;

enum Scope<'a> {
    Connect(&'a Cutoff),
    Call,
}

impl Scope<'_> {
    fn judge<T>(self, total: &Cutoff, result: Result<T>) -> Result<T> {
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::TotalTimeout)
        {
            return result;
        }
        let connect = match self {
            Self::Connect(c) => c.end(),
            Self::Call => Deadline::Never,
        };
        if total.end() == Deadline::Never && connect == Deadline::Never {
            return result;
        }
        let now = straumr_base::time::now(total.clock().as_ref());
        if total.end().passed(now).expect("one request clock") {
            return Err(match result {
                Ok(_) => Error::new(crate::Reason::TotalTimeout { waiting: None }),
                Err(error) => error.behind_total(total.end()),
            });
        }
        // The connector's last poll may have a more precise failure.
        if connect.passed(now).expect("one request clock") && result.is_ok() {
            // What was waited for is known to the call, see `timed_out_in`.
            return Err(Error::new(crate::Reason::AcquisitionTimeout(connect)));
        }
        result
    }
}

pub(super) fn in_time<T>(total: &Cutoff, connect: &Cutoff, result: Result<T>) -> Result<T> {
    Scope::Connect(connect).judge(total, result)
}
pub(super) fn within_total<T>(total: &Cutoff, result: Result<T>) -> Result<T> {
    Scope::Call.judge(total, result)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The wait for the pool is not the connector's.
    #[test]
    fn a_late_step_is_told_of_the_stage_the_call_was_in() {
        let clock = straumr_test_support::HandClock::new();
        let total = Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off);
        let connect = Cutoff::after(clock.handle(), Duration::ZERO);
        for stage in [ConnectStage::Pool, ConnectStage::Connector] {
            let error = in_time(&total, &connect, Ok(())).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            assert_eq!(error.connect_stage(), None);
            let error = error.timed_out_in(Some(stage));
            assert_eq!(error.connect_stage(), Some(stage));
        }
    }
    #[test]
    fn the_same_total_is_reported_only_once_at_a_tie() {
        let clock = straumr_test_support::HandClock::new();
        let end = Cutoff::after(clock.handle(), Duration::ZERO);
        let nested = Error::new(crate::Reason::TotalTimeout { waiting: None });
        let error = within_total(&end, in_time::<()>(&end, &end, Err(nested))).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TotalTimeout);
        assert!(std::error::Error::source(&error).is_none());
    }
}
