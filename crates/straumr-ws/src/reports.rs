//! The engine and policy can run inside a Tokio turn. Only this closed set
//! of reports can be counted there and delivered when the outermost turn has returned the core.

use crate::{PolicyRefusal, Role, WsError};
use straumr_diagnostics::{Event, WsFailure};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Report {
    Failed(Role, WsFailure),
    Refused(PolicyRefusal),
    RefusalWriteFailed(std::io::ErrorKind),
    CloseTimeout,
    WriteTimeout,
    PongSuppressed,
    EntropyUnavailable,
}

impl Report {
    pub(crate) fn failed(connection: u64, role: Role, error: &WsError) {
        let cause = match error {
            WsError::ReservedBits
            | WsError::ReservedOpcode
            | WsError::FragmentedControl
            | WsError::ControlTooLong
            | WsError::InvalidLength
            | WsError::UnmaskedFrame
            | WsError::MaskedFrame
            | WsError::UnexpectedContinuation
            | WsError::ExpectedContinuation
            | WsError::InvalidClosePayload
            | WsError::InvalidCloseCode => WsFailure::Protocol,
            WsError::InvalidUtf8 => WsFailure::InvalidUtf8,
            WsError::FrameTooLarge => WsFailure::FrameTooLarge,
            WsError::MessageTooLarge => WsFailure::MessageTooLarge,
            WsError::UnexpectedEof => WsFailure::UnexpectedEof,
            WsError::ReplyMaskUnavailable(_) => WsFailure::ReplyMaskUnavailable,
            WsError::AllocationFailed => WsFailure::AllocationFailed,
            WsError::MessageTimeout => WsFailure::MessageTimeout,
            WsError::IdleTimeout => WsFailure::IdleTimeout,
            WsError::Refused(_)
            | WsError::RandomUnavailable(_)
            | WsError::OutputFull
            | WsError::CloseTimeout
            | WsError::WriteTimeout => {
                unreachable!("a refused call or transport deadline cannot fail the engine")
            }
        };
        Self::Failed(role, cause).send(connection);
    }

    /// Tells this of the connection with that number, or of none if it is zero.
    pub(crate) fn send(self, connection: u64) {
        #[cfg(feature = "tokio")]
        if straumr_diagnostics::REPORTING && deferred::count(connection, self) {
            return;
        }
        self.deliver(connection);
    }

    fn deliver(self, connection: u64) {
        straumr_diagnostics::report!(self.event(connection));
    }

    pub(crate) fn event(self, connection: u64) -> Event {
        match self {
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
            Self::EntropyUnavailable if connection == 0 => Event::EntropyUnavailable,
            Self::EntropyUnavailable => Event::WsEntropyUnavailable { connection },
        }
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
        kept: [Option<(u64, Report)>; KEPT],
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
        fn add(&mut self, connection: u64, report: Report) {
            if let Some(slot) = self.kept.get_mut(self.len) {
                *slot = Some((connection, report));
                self.len += 1;
                return;
            }
            let count = match report.event(connection).level() {
                straumr_diagnostics::Level::Debug => &mut self.debug,
                straumr_diagnostics::Level::Warn | straumr_diagnostics::Level::Error => {
                    &mut self.warnings
                }
            };
            *count = count.saturating_add(1);
        }

        fn deliver(self) {
            for (connection, report) in self.kept.into_iter().flatten() {
                report.deliver(connection);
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

    pub(super) fn count(connection: u64, report: Report) -> bool {
        PENDING.with_borrow_mut(|pending| {
            let Some(pending) = pending else { return false };
            pending.add(connection, report);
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
                assert!(pending.kept.iter().flatten().map(|(_, r)| r).eq(reports));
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
    fn nested_unwind_keeps_the_outer_diagnostics() {
        let outer = Reports::begin();
        Report::PongSuppressed.send(1);
        let result = std::panic::catch_unwind(|| {
            let _inner = Reports::begin();
            Report::CloseTimeout.send(2);
            panic!("transport");
        });
        assert!(result.is_err());
        outer.expect(&[Report::PongSuppressed, Report::CloseTimeout]);
        drop(outer);
        assert!(!count(1, Report::PongSuppressed));
    }

    #[cfg(test)]
    #[test]
    fn a_turn_bounds_callbacks_and_counts_excess_reports() {
        let (_, events) = straumr_diagnostics::gather(|| {
            let outer = Reports::begin();
            for n in 1..=KEPT + 1000 {
                Report::PongSuppressed.send(n as u64);
            }
            Report::EntropyUnavailable.send(45);
            outer.finish();
        });
        assert_eq!(events.len(), KEPT + 1);
        for (index, event) in events[..KEPT].iter().enumerate() {
            assert_eq!(*event, Report::PongSuppressed.event(index as u64 + 1));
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
