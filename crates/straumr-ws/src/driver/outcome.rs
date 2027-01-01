//! The transport boundary. Only adapters turn raw stream results into these
//! outcomes. In particular a failed poll is terminal even for WouldBlock.
use super::{IoOperation, OutputOp, ReadFeedback};
use crate::driver::InterruptionCause;
use std::io;
use straumr_host::stream::{AfterRead, AfterWrite, Operation, after_read, after_write, conclude};

/// Whether the closing handshake has already delivered both Closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goodbye {
    /// Check a disconnected stream for a buffered error without waiting.
    Exchanged,
    /// The stream still owes a definitive result.
    Required,
}

/// The blocking stream gave control back without attempting more I/O.
#[derive(Debug)]
pub(crate) struct HandBack(pub straumr_base::IoCause, pub InterruptionCause);

impl HandBack {
    pub(crate) fn timeout(error: straumr_base::IoCause) -> Self {
        Self(error, InterruptionCause::Timeout)
    }
    pub(crate) fn deferred() -> Self {
        Self(
            straumr_host::stream::deferred().into(),
            InterruptionCause::Deferred,
        )
    }
}

/// Result of a single write, flush or end of output.
#[derive(Debug)]
pub enum Output<T> {
    /// The stream accepted the operation.
    Done(T),
    /// Retry without resetting the stall timer.
    Interrupted,
    /// Wake registered.
    Pending,
    /// The stream ran out of room.
    Blocked(straumr_base::IoCause),
    /// A session timer stopped the attempt.
    Due(straumr_base::IoCause),
    /// This operation cannot be retried.
    Failed(straumr_base::IoCause),
}

impl<T> Output<T> {
    /// A stream that is polled waits with `Pending`, so whatever else it says is the end.
    #[cfg(any(test, feature = "tokio", feature = "dial"))]
    pub(crate) fn polled(result: io::Result<T>) -> Self {
        match result {
            Ok(value) => Self::Done(value),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                straumr_base::panics::discard(e);
                Self::Interrupted
            }
            Err(e) => Self::Failed(conclude(e).into()),
        }
    }

    pub(crate) fn blocked(
        result: io::Result<T>,
        operation: &mut Operation,
    ) -> Result<Self, HandBack> {
        let e = match result {
            Ok(value) => return Ok(Self::Done(value)),
            Err(e) => e,
        };
        Ok(match after_write(&e) {
            AfterWrite::Interrupted => {
                straumr_base::panics::discard(e);
                Self::Interrupted
            }
            AfterWrite::Deferred => return Err(HandBack(e.into(), InterruptionCause::Deferred)),
            AfterWrite::NoRoom if operation.resume_paced(&e) => Self::Due(e.into()),
            AfterWrite::NoRoom => Self::Blocked(e.into()),
            AfterWrite::Final => Self::Failed(conclude(e).into()),
        })
    }
}

impl OutputOp {
    #[must_use]
    /// Operation to report with an error.
    pub fn operation(self) -> IoOperation {
        match self {
            Self::Write => IoOperation::Write,
            Self::Flush => IoOperation::Flush,
        }
    }

    pub(crate) fn checked(self, room: usize, result: io::Result<usize>) -> io::Result<usize> {
        match self {
            Self::Write => match straumr_base::Transfer::Write.count(room, result)? {
                0 => Err(io::ErrorKind::WriteZero.into()),
                n => Ok(n),
            },
            Self::Flush => result,
        }
    }
}

impl ReadFeedback {
    /// As [`Output::polled`]. Nobody waits in a poll, so none is given up to tell of a loss.
    #[cfg(any(test, feature = "tokio", feature = "dial"))]
    pub(crate) fn polled(read: io::Result<usize>) -> Self {
        match read {
            Ok(0) => Self::Eof,
            Ok(n) => Self::Bytes(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                straumr_base::panics::discard(e);
                Self::Interrupted
            }
            Err(e) => Self::Failed(conclude(e).into()),
        }
    }

    pub(crate) fn blocked(
        read: io::Result<usize>,
        operation: &mut Operation,
    ) -> Result<Self, HandBack> {
        let e = match read {
            Ok(0) => return Ok(Self::Eof),
            Ok(n) => return Ok(Self::Bytes(n)),
            Err(e) => e,
        };
        Ok(match after_read(&e) {
            AfterRead::Interrupted => {
                straumr_base::panics::discard(e);
                Self::Interrupted
            }
            AfterRead::Recalled => return Err(HandBack(e.into(), InterruptionCause::Recalled)),
            AfterRead::Deferred => return Err(HandBack(e.into(), InterruptionCause::Deferred)),
            AfterRead::NewsOfLoss => {
                operation.resume(&e);
                Self::News(e.into())
            }
            AfterRead::NotReady if operation.resume_paced(&e) => Self::Due(e.into()),
            AfterRead::NotReady => Self::Timeout(e.into()),
            AfterRead::Final => Self::Failed(conclude(e).into()),
        })
    }
}

impl Goodbye {
    pub(crate) fn confirmation(self) -> straumr_host::stream::Confirmation {
        match self {
            Self::Exchanged => straumr_host::stream::Confirmation::Probe,
            Self::Required => straumr_host::stream::Confirmation::Wait,
        }
    }
}
