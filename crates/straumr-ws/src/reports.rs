//! The engine and policy can run inside a Tokio turn. Only this closed set
//! of reports can be counted there and delivered when the outermost turn has returned the core.

use crate::{PolicyRefusal, Role};
use straumr_diagnostics::{ConnectionId, Event, WsFailure};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Report {
    Cleanup(straumr_diagnostics::WsCleanup),
    PingAllocationFailed,
    Failed(Role, WsFailure),
    Refused(PolicyRefusal),
    RefusalWriteFailed(std::io::ErrorKind),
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

/// A source may fail before a connection exists. This observation still
/// has to wait for the outermost Tokio turn like any other.
pub(crate) fn entropy_unavailable() {
    Notice::EntropyUnavailable.send();
}

#[derive(Clone, Copy)]
enum Notice {
    Connected(ConnectionId, Report),
    EntropyUnavailable,
}

impl Notice {
    fn event(self) -> Event {
        match self {
            Self::Connected(id, report) => report.event(id),
            Self::EntropyUnavailable => Event::EntropyUnavailable,
        }
    }

    fn send(self) {
        #[cfg(feature = "tokio")]
        if straumr_diagnostics::REPORTING && deferred::count(self) {
            return;
        }
        self.deliver();
    }

    fn deliver(self) {
        straumr_diagnostics::report!(self.event());
    }
}

#[cfg(feature = "tokio")]
pub(crate) use deferred::Reports;

#[cfg(feature = "tokio")]
mod deferred {
    use super::*;
    use crate::tuning::REPORTS_KEPT as KEPT;
    use std::cell::RefCell;

    #[cfg(test)]
    impl Reports {
        pub(crate) const ALL: &[Report] = &[
            Report::Cleanup(straumr_diagnostics::WsCleanup::DrainLimit),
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
            Report::RefusalWriteFailed(std::io::ErrorKind::BrokenPipe),
        ];
    }

    struct Pending {
        kept: [Option<Notice>; KEPT],
        len: usize,
        debug: usize,
        warnings: usize,
    }

    impl Default for Pending {
        fn default() -> Self {
            Self {
                kept: [None; KEPT],
                len: 0,
                debug: 0,
                warnings: 0,
            }
        }
    }

    impl Pending {
        fn add(&mut self, notice: Notice) {
            if let Some(slot) = self.kept.get_mut(self.len) {
                *slot = Some(notice);
                self.len += 1;
                return;
            }
            let count = match notice.event().level() {
                straumr_diagnostics::Level::Debug => &mut self.debug,
                straumr_diagnostics::Level::Warn | straumr_diagnostics::Level::Error => {
                    &mut self.warnings
                }
            };
            *count = count.saturating_add(1);
        }

        fn deliver(self) {
            for notice in self.kept.into_iter().flatten() {
                notice.deliver();
            }
            if self.debug != 0 || self.warnings != 0 {
                straumr_diagnostics::report!(Event::WsReportsOmitted {
                    debug: self.debug,
                    warnings: self.warnings
                });
            }
        }
    }

    thread_local! {
        static PENDING: RefCell<Option<Pending>> = const { RefCell::new(None) };
    }

    pub(super) fn count(notice: Notice) -> bool {
        PENDING.with_borrow_mut(|pending| {
            let Some(pending) = pending else { return false };
            pending.add(notice);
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
                    *pending = Some(Pending::default());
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
                    pending.deliver();
                }
            }
        }

        /// Of whatever connection.
        #[cfg(test)]
        pub(crate) fn expect(&self, reports: &[Report]) {
            PENDING.with_borrow(|pending| {
                let pending = pending.as_ref().unwrap();
                let actual = pending.kept.iter().flatten().map(|notice| match notice {
                    Notice::Connected(_, report) => Some(report),
                    Notice::EntropyUnavailable => None,
                });
                assert!(actual.eq(reports.iter().map(Some)));
                assert_eq!((pending.debug, pending.warnings), (0, 0));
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
            entropy_unavailable();
            Report::EntropyUnavailable.send(connection);
            turn.finish();
        });
        assert_eq!(
            events,
            [
                Event::EntropyUnavailable,
                Event::WsEntropyUnavailable { connection }
            ]
        );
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

    #[cfg(test)]
    #[test]
    fn a_turn_bounds_callbacks_and_counts_excess_reports() {
        let ids: [_; KEPT] = std::array::from_fn(|_| ConnectionId::next());
        let (_, events) = straumr_diagnostics::gather(|| {
            let outer = Reports::begin();
            for id in ids
                .into_iter()
                .chain((0..1000).map(|_| ConnectionId::next()))
            {
                Report::PongSuppressed.send(id);
            }
            Report::EntropyUnavailable.send(ConnectionId::next());
            outer.finish();
        });
        assert_eq!(events.len(), KEPT + 1);
        for (index, event) in events[..KEPT].iter().enumerate() {
            let id = ids[index];
            assert_eq!(*event, Report::PongSuppressed.event(id));
        }
        assert_eq!(
            events[KEPT],
            Event::WsReportsOmitted {
                debug: 1000,
                warnings: 1
            }
        );
    }
}
