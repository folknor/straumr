//! The transport boundary. Only adapters turn raw stream results into these
//! outcomes. In particular a failed poll is terminal even for WouldBlock.
use super::{IoOperation, OutputOp, ReadFeedback};
use crate::InterruptionCause;
use std::io;
use straumr_host::{Operation, Retry, Way, blocking_retry, over};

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
pub(crate) struct HandBack(pub io::Error, pub InterruptionCause);

impl HandBack {
    pub(crate) fn timeout(error: io::Error) -> Self {
        Self(error, InterruptionCause::Timeout)
    }
    pub(crate) fn deferred() -> Self {
        Self(straumr_host::deferred(), InterruptionCause::Deferred)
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
    Blocked(io::Error),
    /// A session timer stopped the attempt.
    Due(io::Error),
    /// This operation cannot be retried.
    Failed(io::Error),
}

impl<T> Output<T> {
    pub(crate) fn classify(
        result: io::Result<T>,
        blocking: Option<&mut Operation>,
    ) -> Result<Self, HandBack> {
        Ok(match result {
            Ok(value) => Self::Done(value),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                straumr_base::panics::discard(e);
                Self::Interrupted
            }
            Err(e) if blocking.is_some() && straumr_host::is_deferred(&e) => {
                return Err(HandBack(e, InterruptionCause::Deferred));
            }
            Err(e) if blocking.is_some() && blocking_retry(&e, Way::Write) == Retry::Room => {
                if blocking.is_some_and(|operation| operation.resume_paced(&e)) {
                    Self::Due(e)
                } else {
                    Self::Blocked(e)
                }
            }
            Err(e) => Self::Failed(over(e)),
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
    pub(crate) fn classify(
        read: io::Result<usize>,
        blocking: Option<&mut Operation>,
    ) -> Result<Self, HandBack> {
        Ok(match read {
            Ok(0) => Self::Eof,
            Ok(n) => Self::Bytes(n),
            Err(e) if blocking.is_some() && straumr_host::is_recalled(&e) => {
                return Err(HandBack(e, InterruptionCause::Recalled));
            }
            Err(e) if blocking.is_some() && straumr_host::is_deferred(&e) => {
                return Err(HandBack(e, InterruptionCause::Deferred));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                straumr_base::panics::discard(e);
                Self::Interrupted
            }
            Err(e) if straumr_host::is_news_of_loss(&e) => {
                if let Some(op) = blocking {
                    op.resume(&e);
                }
                Self::News(e)
            }
            Err(e) if blocking.is_some() && blocking_retry(&e, Way::Read) == Retry::Input => {
                if blocking.is_some_and(|op| op.resume_paced(&e)) {
                    Self::Due(e)
                } else {
                    Self::Timeout(e)
                }
            }
            Err(e) => Self::Failed(over(e)),
        })
    }
}

impl Goodbye {
    pub(crate) fn confirmation(self) -> straumr_host::Confirmation {
        match self {
            Self::Exchanged => straumr_host::Confirmation::Probe,
            Self::Required => straumr_host::Confirmation::Wait,
        }
    }
}
