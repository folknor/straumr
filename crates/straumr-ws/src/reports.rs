//! The engine and policy can run inside a Tokio turn. Only this closed set
//! of reports can be counted there and delivered when the outermost turn has returned the core.

use crate::model::WsFailure;
use crate::model::{PolicyRefusal, Role};
use crate::telemetry::Event;
use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_base::ids::ConnectionId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Report {
    Cleanup(crate::model::WsCleanup),
    PingAllocationFailed,
    Failed(Role, WsFailure),
    Refused(PolicyRefusal),
    RefusalWriteFailed(straumr_base::IoCode),
    CloseTimeout,
    WriteTimeout,
    PongSuppressed,
    EntropyUnavailable,
}

impl Report {
    pub(crate) fn failed(connection: ConnectionId, role: Role, cause: WsFailure) {
        Self::Failed(role, cause).send(connection);
    }

    pub(crate) fn send(self, connection: ConnectionId) {
        Notice::Connected(connection, self).send();
    }

    pub(crate) fn event(self, connection: ConnectionId) -> Event {
        match self {
            Self::Cleanup(outcome) => Event::WsCleanupIncomplete {
                connection,
                outcome,
            },
            Self::PingAllocationFailed => Event::WsPingAllocationFailed { connection },
            Self::Failed(role, cause) => Event::WsFailed {
                connection,
                role,
                cause,
            },
            Self::Refused(cause) => Event::WsRefused { connection, cause },
            Self::CloseTimeout => Event::WsCloseTimeout { connection },
            Self::WriteTimeout => Event::WsWriteTimeout { connection },
            Self::PongSuppressed => Event::WsPongSuppressed { connection },
            Self::RefusalWriteFailed(kind) => Event::WsRefusalWriteFailed { connection, kind },
            Self::EntropyUnavailable => Event::WsEntropyUnavailable { connection },
        }
    }
}

/// Fills `dest` from a source that has no connection yet, or that others ask as well. Its failure
/// has no number, and still has to wait for the outermost Tokio turn like any other report.
pub(crate) fn draw(source: &dyn EntropySource, dest: &mut [u8]) -> Result<(), EntropyError> {
    source
        .try_fill(dest)
        .inspect_err(|_| Notice::EntropyUnavailable.send())
}

#[derive(Clone, Copy)]
enum Notice {
    Connected(ConnectionId, Report),
    EntropyUnavailable,
}

impl Notice {
    fn send(self) {
        #[cfg(feature = "tokio")]
        if straumr_diagnostics::REPORTING && deferred::count(self) {
            return;
        }
        self.deliver();
    }

    fn deliver(self) {
        match self {
            Self::Connected(id, report) => straumr_diagnostics::report!(report.event(id)),
            Self::EntropyUnavailable => {
                straumr_diagnostics::report!(straumr_diagnostics::EntropyEvent::EntropyUnavailable);
            }
        }
    }
}

#[cfg(feature = "tokio")]
pub(crate) use deferred::Reports;

#[cfg(feature = "tokio")]
mod deferred {
    #[cfg(test)]
    use crate::model::{PolicyRefusal, Role, WsFailure};
    use crate::reports::Notice;
    #[cfg(test)]
    use crate::reports::Report;
    #[cfg(test)]
    use crate::telemetry::Event;
    use crate::tuning::REPORTS_KEPT as KEPT;
    use std::cell::RefCell;
    #[cfg(test)]
    use straumr_base::ids::ConnectionId;

    #[cfg(test)]
    impl Reports {
        pub(crate) const ALL: &[Report] = &[
            Report::Cleanup(crate::model::WsCleanup::DrainLimit),
            Report::PingAllocationFailed,
            Report::PongSuppressed,
            Report::CloseTimeout,
            Report::EntropyUnavailable,
            Report::WriteTimeout,
            Report::Refused(PolicyRefusal::Host),
            Report::Refused(PolicyRefusal::Origin),
            Report::Refused(PolicyRefusal::ProtocolRequired),
            Report::Failed(Role::Client, WsFailure::Protocol),
            Report::Failed(Role::Client, WsFailure::InvalidUtf8),
            Report::Failed(Role::Client, WsFailure::FrameTooLarge),
            Report::Failed(Role::Client, WsFailure::MessageTooLarge),
            Report::Failed(Role::Client, WsFailure::UnexpectedEof),
            Report::Failed(Role::Client, WsFailure::ReplyMaskUnavailable),
            Report::Failed(Role::Client, WsFailure::AllocationFailed),
            Report::Failed(Role::Client, WsFailure::MessageTimeout),
            Report::Failed(Role::Client, WsFailure::IdleTimeout),
            Report::Failed(Role::Server, WsFailure::Protocol),
            Report::Failed(Role::Server, WsFailure::InvalidUtf8),
            Report::Failed(Role::Server, WsFailure::FrameTooLarge),
            Report::Failed(Role::Server, WsFailure::MessageTooLarge),
            Report::Failed(Role::Server, WsFailure::UnexpectedEof),
            Report::Failed(Role::Server, WsFailure::ReplyMaskUnavailable),
            Report::Failed(Role::Server, WsFailure::AllocationFailed),
            Report::Failed(Role::Server, WsFailure::MessageTimeout),
            Report::Failed(Role::Server, WsFailure::IdleTimeout),
            Report::RefusalWriteFailed(straumr_base::IoCode {
                kind: std::io::ErrorKind::BrokenPipe,
                raw: None,
            }),
        ];
    }

    impl straumr_diagnostics::queue::Queued for Notice {
        fn level(&self) -> straumr_diagnostics::Level {
            match *self {
                Self::Connected(id, report) => report.event(id).level(),
                Self::EntropyUnavailable => {
                    straumr_diagnostics::EntropyEvent::EntropyUnavailable.level()
                }
            }
        }
    }

    type Pending = straumr_diagnostics::queue::Inline<Notice, KEPT>;

    thread_local! {
        static PENDING: RefCell<Option<Pending>> = const { RefCell::new(None) };
    }

    pub(in crate::reports) fn count(notice: Notice) -> bool {
        PENDING.with_borrow_mut(|pending| {
            let Some(pending) = pending else { return false };
            pending.push(notice);
            true
        })
    }

    // A transport may drive another socket synchronously. Even if that
    // inner turn unwinds, its observations belong to the outermost turn.
    pub(crate) struct Reports {
        owner: bool,
        thread: std::marker::PhantomData<std::rc::Rc<()>>,
    }

    impl Reports {
        pub(crate) fn begin() -> Self {
            let owner = straumr_diagnostics::REPORTING
                && PENDING.with_borrow_mut(|pending| {
                    if pending.is_some() {
                        return false;
                    }
                    *pending = Some(Pending::new("websocket"));
                    true
                });
            Self {
                owner,
                thread: std::marker::PhantomData,
            }
        }

        pub(crate) fn finish(mut self) {
            if self.owner {
                self.owner = false;
                if let Some(pending) = PENDING.take() {
                    let (reports, loss) = pending.finish();
                    for notice in reports {
                        notice.deliver();
                    }
                    if let Some(loss) = loss {
                        straumr_diagnostics::report!(loss);
                    }
                }
            }
        }

        /// Of whatever connection.
        #[cfg(test)]
        pub(crate) fn expect(&self, reports: &[Report]) {
            PENDING.with_borrow(|pending| {
                let pending = pending.as_ref().unwrap();
                let actual = pending.entries().map(|notice| match notice {
                    Notice::Connected(_, report) => Some(report),
                    Notice::EntropyUnavailable => None,
                });
                assert!(actual.eq(reports.iter().map(Some)));
                assert_eq!(pending.entries().count(), reports.len());
            });
        }
    }

    impl Drop for Reports {
        fn drop(&mut self) {
            if self.owner {
                PENDING.take();
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn entropy_before_and_after_connection_assignment_keeps_its_scope() {
        let connection = ConnectionId::next();
        let (_, events) = straumr_diagnostics::gather(|| {
            let turn = Reports::begin();
            Notice::EntropyUnavailable.send();
            Report::EntropyUnavailable.send(connection);
            turn.finish();
        });
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0],
            straumr_diagnostics::EntropyEvent::EntropyUnavailable
        );
        assert_eq!(events[1], Event::WsEntropyUnavailable { connection });
    }

    #[cfg(test)]
    #[test]
    fn nested_unwind_keeps_the_outer_diagnostics() {
        let outer = Reports::begin();
        Report::PongSuppressed.send(ConnectionId::next());
        let result = std::panic::catch_unwind(|| {
            let _inner = Reports::begin();
            Report::CloseTimeout.send(ConnectionId::next());
            panic!("transport");
        });
        assert!(result.is_err());
        outer.expect(&[Report::PongSuppressed, Report::CloseTimeout]);
        drop(outer);
        assert!(!count(Notice::EntropyUnavailable));
    }

    /// A peer can cause any number of debug reports. They make no warning, and take no warning's
    /// place.
    #[cfg(test)]
    #[test]
    fn a_turn_bounds_callbacks_and_counts_excess_reports() {
        const EXCESS: usize = 1000;
        for warns in [false, true] {
            let ids: [_; KEPT] = std::array::from_fn(|_| ConnectionId::next());
            let last = ConnectionId::next();
            let (_, events) = straumr_diagnostics::gather(|| {
                let outer = Reports::begin();
                if warns {
                    Report::EntropyUnavailable.send(last);
                }
                for id in ids
                    .into_iter()
                    .chain((0..EXCESS).map(|_| ConnectionId::next()))
                {
                    Report::PongSuppressed.send(id);
                }
                if warns {
                    Report::EntropyUnavailable.send(last);
                }
                outer.finish();
            });
            let warning = || warns.then(|| Report::EntropyUnavailable.event(last));
            let calm = ids[..KEPT - 2 * usize::from(warns)].iter();
            let kept = warning()
                .into_iter()
                .chain(calm.map(|id| Report::PongSuppressed.event(*id)))
                .chain(warning());
            assert_eq!(events.len(), KEPT + 1);
            let same = events.iter().zip(kept).filter(|(told, kept)| *told == kept);
            assert_eq!(same.count(), KEPT);
            let loss = straumr_diagnostics::ReportsOmitted {
                source: "websocket",
                debug: EXCESS + 2 * usize::from(warns),
                warnings: 0,
                errors: 0,
            };
            assert_eq!(events[KEPT], loss);
            assert_eq!(events[KEPT].level(), straumr_diagnostics::Level::Debug);
        }
    }
}
