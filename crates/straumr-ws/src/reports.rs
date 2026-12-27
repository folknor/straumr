//! The engine and policy can run inside a Tokio turn. Only this closed set
//! of reports can be counted there and delivered when the outermost turn has returned the core.

use crate::{PolicyRefusal, Role, WsError};
use straumr_diagnostics::{Event, WsFailure};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Report {
    Failed(Role, WsFailure),
    Refused(PolicyRefusal),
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
            Self::EntropyUnavailable => Event::EntropyUnavailable,
        }
    }
}

#[cfg(feature = "tokio")]
pub(crate) use deferred::Reports;

#[cfg(feature = "tokio")]
mod deferred {
    use super::*;
    use crate::tuning::REPORTS_KEPT as KEPT;
    use Role::{Client, Server};
    use std::cell::RefCell;

    // The same exhaustive inventory selects a counter and drains it.
    // No allocation on failure, and no fallback to user code during the turn.
    macro_rules! counters {
        ($($field:ident: $kind:ident $(($($arg:path),+))?),+ $(,)?) => {
            #[derive(Default, Debug, PartialEq, Eq)]
            struct Counts { $($field: usize),+ }

            impl Counts {
                #[deny(unreachable_patterns)]
                fn add(&mut self, report: Report, times: usize) {
                    let value = match report {
                        $(Report::$kind $(($($arg),+))? => &mut self.$field),+
                    };
                    *value = value.saturating_add(times);
                }

                fn deliver(self) {
                    $(for _ in 0..self.$field {
                        Report::$kind $(($($arg),+))?.deliver(0);
                    })+
                }
            }

            #[cfg(test)]
            impl Reports {
                pub(crate) const ALL: &[Report] = &[$(Report::$kind $(($($arg),+))?),+];
            }
        }
    }

    counters! {
        pong: PongSuppressed,
        close: CloseTimeout,
        entropy: EntropyUnavailable,
        write: WriteTimeout,
        host: Refused(PolicyRefusal::Host),
        origin: Refused(PolicyRefusal::Origin),
        protocol_required: Refused(PolicyRefusal::ProtocolRequired),
        client_protocol: Failed(Client, WsFailure::Protocol),
        client_utf8: Failed(Client, WsFailure::InvalidUtf8),
        client_frame: Failed(Client, WsFailure::FrameTooLarge),
        client_message: Failed(Client, WsFailure::MessageTooLarge),
        client_eof: Failed(Client, WsFailure::UnexpectedEof),
        client_mask: Failed(Client, WsFailure::ReplyMaskUnavailable),
        client_allocation: Failed(Client, WsFailure::AllocationFailed),
        client_timeout: Failed(Client, WsFailure::MessageTimeout),
        client_idle: Failed(Client, WsFailure::IdleTimeout),
        server_protocol: Failed(Server, WsFailure::Protocol),
        server_utf8: Failed(Server, WsFailure::InvalidUtf8),
        server_frame: Failed(Server, WsFailure::FrameTooLarge),
        server_message: Failed(Server, WsFailure::MessageTooLarge),
        server_eof: Failed(Server, WsFailure::UnexpectedEof),
        server_mask: Failed(Server, WsFailure::ReplyMaskUnavailable),
        server_allocation: Failed(Server, WsFailure::AllocationFailed),
        server_timeout: Failed(Server, WsFailure::MessageTimeout),
        server_idle: Failed(Server, WsFailure::IdleTimeout),
    }

    /// What happened, how often, and to which connection.
    #[derive(Clone, Copy)]
    struct Seen {
        connection: u64,
        report: Report,
        times: usize,
    }

    #[derive(Default)]
    struct Pending {
        /// In the order in which they first came, without a gap.
        kept: [Option<Seen>; KEPT],
        /// All others, of which nobody will know whose they were.
        rest: Counts,
    }

    impl Pending {
        fn add(&mut self, connection: u64, report: Report) {
            for slot in &mut self.kept {
                let seen = slot.get_or_insert(Seen {
                    connection,
                    report,
                    times: 0,
                });
                if (seen.connection, seen.report) == (connection, report) {
                    seen.times = seen.times.saturating_add(1);
                    return;
                }
            }
            self.rest.add(report, 1);
        }

        fn deliver(self) {
            for seen in self.kept.into_iter().flatten() {
                for _ in 0..seen.times {
                    seen.report.deliver(seen.connection);
                }
            }
            self.rest.deliver();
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
            Self { owner }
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
            let mut expected = Counts::default();
            for &report in reports {
                expected.add(report, 1);
            }
            let seen = PENDING.with_borrow(|pending| {
                let pending = pending.as_ref().unwrap();
                let mut all = Counts { ..pending.rest };
                for seen in pending.kept.iter().flatten() {
                    all.add(seen.report, seen.times);
                }
                all
            });
            assert_eq!(seen, expected);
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

    /// The same of the same connection takes one place, and what finds none is told all the same.
    #[cfg(test)]
    #[test]
    fn a_turn_keeps_connections_apart_as_far_as_it_has_places() {
        let mut pending = Pending::default();
        let kept = KEPT as u64;
        for connection in 1..=kept + 2 {
            for _ in 0..2 {
                pending.add(connection, Report::PongSuppressed);
            }
        }
        let seen = || pending.kept.iter().flatten();
        assert!(seen().all(|seen| seen.times == 2));
        assert!(seen().map(|seen| seen.connection).eq(1..=kept));
        let mut rest = Counts::default();
        rest.add(Report::PongSuppressed, 4);
        assert_eq!(pending.rest, rest);
    }
}
