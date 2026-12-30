//! Selection can fail before the first route, or between attempts.
use crate::{ConnectError, ConnectFailure, FailedRoute, LookupError, TimeLimit};
use straumr_diagnostics::{ClientConnection, Event, ProxyLookupFailure as Cause, report};

pub(super) enum SelectionFailure {
    Lookup(LookupError),
    Timeout(TimeLimit),
    BeforeNext(TimeLimit, Vec<FailedRoute>),
    EmptyPlan,
}
impl SelectionFailure {
    pub fn report(self, connection: Option<ClientConnection>) -> ConnectError {
        let (cause, error) = match self {
            Self::Lookup(e) => (e.cause(), ConnectError::lookup(e)),
            Self::Timeout(limit) => (
                Cause::Timeout(limit),
                ConnectError::before(ConnectFailure::LookupTimeout(limit)),
            ),
            Self::BeforeNext(limit, others) => (
                Cause::BeforeNextRoute(limit),
                ConnectError::new(ConnectFailure::BeforeNextRoute(limit), others.into()),
            ),
            Self::EmptyPlan => (
                Cause::Internal,
                ConnectError::before(ConnectFailure::EmptyPlan),
            ),
        };
        report!(Event::ProxyLookupFailed { connection, cause });
        error
    }
}
