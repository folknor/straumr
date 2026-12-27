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
    pub(crate) fn failed(role: Role, error: &WsError) {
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
        Self::Failed(role, cause).send();
    }

    pub(crate) fn send(self) {
        #[cfg(feature = "tokio")]
        if straumr_diagnostics::REPORTING && deferred::count(self) {
            return;
        }
        self.deliver();
    }

    fn deliver(self) {
        straumr_diagnostics::report!(self.event());
    }

    pub(crate) fn event(self) -> Event {
        match self {
            Self::Failed(role, cause) => Event::WsFailed { role, cause },
            Self::Refused(cause) => Event::WsRefused { cause },
            Self::CloseTimeout => Event::WsCloseTimeout,
            Self::WriteTimeout => Event::WsWriteTimeout,
            Self::PongSuppressed => Event::WsPongSuppressed,
            Self::EntropyUnavailable => Event::EntropyUnavailable,
        }
    }
}

#[cfg(feature = "tokio")]
pub(crate) use deferred::Reports;

#[cfg(feature = "tokio")]
mod deferred {
    use super::*;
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
                fn add(&mut self, report: Report) {
                    let value = match report {
                        $(Report::$kind $(($($arg),+))? => &mut self.$field),+
                    };
                    *value = value.saturating_add(1);
                }

                fn deliver(self) {
                    $(for _ in 0..self.$field {
                        Report::$kind $(($($arg),+))?.deliver();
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

    thread_local! {
        static PENDING: RefCell<Option<Counts>> = const { RefCell::new(None) };
    }

    pub(super) fn count(report: Report) -> bool {
        PENDING.with_borrow_mut(|pending| {
            let Some(counts) = pending else { return false };
            counts.add(report);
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
                    *pending = Some(Counts::default());
                    true
                });
            Self { owner }
        }

        pub(crate) fn finish(mut self) {
            if self.owner {
                self.owner = false;
                if let Some(counts) = PENDING.take() {
                    counts.deliver();
                }
            }
        }

        #[cfg(test)]
        pub(crate) fn expect(&self, reports: &[Report]) {
            let mut expected = Counts::default();
            for &report in reports {
                expected.add(report);
            }
            PENDING.with_borrow(|pending| assert_eq!(pending.as_ref(), Some(&expected)));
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
        Report::PongSuppressed.send();
        let result = std::panic::catch_unwind(|| {
            let _inner = Reports::begin();
            Report::CloseTimeout.send();
            panic!("transport");
        });
        assert!(result.is_err());
        outer.expect(&[Report::PongSuppressed, Report::CloseTimeout]);
        drop(outer);
        assert!(!count(Report::PongSuppressed));
    }
}
