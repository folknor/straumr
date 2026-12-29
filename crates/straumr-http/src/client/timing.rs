//! Deadline precedence for connection steps and completed calls.
use super::*;

enum Scope<'a> {
    Connect(&'a Cutoff),
    Call,
}

impl Scope<'_> {
    fn judge<T>(self, total: &Cutoff, result: Result<T>) -> Result<T> {
        // A connector can return a TotalTimeout belonging to another call.
        // Only the outer boundary has already classified our own total.
        if matches!(self, Self::Call)
            && result
                .as_ref()
                .is_err_and(|e| e.kind() == ErrorKind::TotalTimeout)
        {
            return result;
        }
        let connect = match self {
            Self::Connect(c) => c.end(),
            Self::Call => Deadline::NEVER,
        };
        if total.end() == Deadline::NEVER && connect == Deadline::NEVER {
            return result;
        }
        let now = straumr_time::now(total.clock().as_ref());
        if total.end().passed(now) {
            return Err(match result {
                Ok(_) => Error::new(ErrorKind::TotalTimeout),
                Err(error) => error.behind_total(total.end()),
            });
        }
        // The connector's last poll may have a more precise failure.
        if connect.passed(now) && result.is_ok() {
            return Err(Error::new(ErrorKind::ConnectTimeout));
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

#[test]
fn nested_total_is_preserved_only_once_at_a_tie() {
    let clock = straumr_test_support::HandClock::new();
    let end = Cutoff::after(clock.handle(), Duration::ZERO);
    let nested = Error::new(ErrorKind::TotalTimeout);
    let error = within_total(&end, in_time::<()>(&end, &end, Err(nested))).unwrap_err();
    let source = std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<Error>()
        .unwrap();
    assert_eq!(source.kind(), ErrorKind::TotalTimeout);
    assert!(std::error::Error::source(source).is_none());
}
