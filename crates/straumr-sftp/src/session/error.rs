//! What a session refuses, and what ends one.

use std::fmt;

use super::Misuse;
use crate::proto::{DecodeError, Extension, RequestTooLong, Violation};
use straumr_base::ids::SessionId;

/// Why a [`Session`](super::Session) does not do what it was asked for.
///
/// [`Protocol`](Self::Protocol) and [`Limit`](Self::Limit) errors from
/// [`Session::receive`](super::Session::receive) or
/// [`Session::receive_at`](super::Session::receive_at) end the session.
/// Limits encountered while queuing requests leave it usable.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionError {
    /// The opening is not over: the version of the server has not come, or its limits. The
    /// session can still be used.
    NotReady,
    /// The session has ended.
    Ended,
    /// The output has ended, so nothing can be asked any more.
    OutputEnded,
    /// The handle belongs to another session.
    ForeignHandle,
    /// The server has not advertised this extension, or not in this version.
    Unsupported(Extension),
    /// A bound of the session was reached.
    Limit(SessionLimit),
    /// The server broke the protocol, which ends the session.
    Protocol {
        /// How.
        violation: Violation,
        /// The number of the session.
        session: SessionId,
    },
    /// The driver broke the contract of the session.
    Misuse(Misuse),
    /// A reply did not fit its ticket although it was checked before, which is a mistake of
    /// this crate.
    ReplyType,
}

/// A bound of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionLimit {
    /// Requests without an answer, and answers that nobody has taken.
    Outstanding(usize),
    /// Closes of abandoned handles.
    Cleanup(usize),
    /// Bytes of answers that nobody has taken.
    ReplyBytes(usize),
    /// One request.
    Request(RequestTooLong),
}

impl From<SessionLimit> for SessionError {
    fn from(limit: SessionLimit) -> Self {
        Self::Limit(limit)
    }
}

impl From<RequestTooLong> for SessionError {
    fn from(error: RequestTooLong) -> Self {
        Self::Limit(SessionLimit::Request(error))
    }
}

impl From<Misuse> for SessionError {
    fn from(misuse: Misuse) -> Self {
        Self::Misuse(misuse)
    }
}

impl fmt::Display for SessionLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Outstanding(_) => f.write_str("too many outstanding requests"),
            Self::Cleanup(_) => f.write_str("too many handles to clean up"),
            Self::ReplyBytes(_) => f.write_str("decoded replies exceed the session byte budget"),
            Self::Request(error) => error.fmt(f),
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotReady => f.write_str("the SFTP session has not begun yet"),
            Self::Ended => f.write_str("the SFTP session has already ended"),
            Self::OutputEnded => f.write_str("the output of the SFTP session has ended"),
            Self::ForeignHandle => f.write_str("the handle was not opened by this session"),
            Self::Unsupported(extension) => {
                write!(f, "the server does not support {}", extension.name)
            }
            Self::Limit(limit) => write!(f, "limit exceeded: {limit}"),
            Self::Protocol { violation, .. } => write!(f, "SFTP protocol error: {violation}"),
            Self::Misuse(misuse) => write!(f, "SFTP driver error: {misuse}"),
            Self::ReplyType => f.write_str("a checked reply disagreed with its ticket"),
        }
    }
}

// quotes: what the violation quotes.
impl std::error::Error for SessionError where Self: Send + Sync + 'static {}

/// What ends a session, before the session puts its number to it.
pub(super) enum Broken {
    Violation(Violation),
    Limit(SessionLimit),
}

impl From<Violation> for Broken {
    fn from(violation: Violation) -> Self {
        Self::Violation(violation)
    }
}

impl Broken {
    pub(super) fn in_session(self, session: SessionId) -> SessionError {
        match self {
            Self::Violation(violation) => SessionError::Protocol { violation, session },
            Self::Limit(limit) => SessionError::Limit(limit),
        }
    }
}

/// The session lets go of its decoder as soon as that fails, so nobody asks a failed one.
pub(super) fn decoded(error: DecodeError) -> Broken {
    match error {
        DecodeError::Violation(violation) => Broken::Violation(violation),
        DecodeError::Failed => unreachable!("a failed decoder is not kept"),
    }
}
