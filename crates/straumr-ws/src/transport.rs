//! A stream that has failed for good. The drivers find it out, and the connection keeps it, so
//! that whoever takes the connection over knows why nothing more can be sent. How a call that was
//! only interrupted goes on is for the drivers alone.

use std::{fmt, io};
use straumr_base::Shown;

/// The stream operation that reported a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoOperation {
    /// Reading frames or an opening head.
    Read,
    /// Writing bytes.
    Write,
    /// Flushing accepted bytes.
    Flush,
    /// Ending the output side.
    Shutdown,
    /// Opening deadline or setup outside a stream call.
    Opening,
    /// No stream call is known, for example a driver panic.
    Other,
}

impl IoOperation {
    /// What a message says where the error itself is the source.
    pub(crate) fn failure(self) -> &'static str {
        match self {
            Self::Read => "reading the WebSocket stream failed",
            Self::Write => "writing the WebSocket stream failed",
            Self::Flush => "flushing the WebSocket stream failed",
            Self::Shutdown => "ending WebSocket output failed",
            Self::Opening => "opening the WebSocket stream failed",
            Self::Other => "the stream of the WebSocket failed",
        }
    }
}

/// A permanent failure of the stream. All who are told of it share the one error.
/// Dereferencing borrows it.
#[derive(Clone)]
pub struct TransportFailure {
    /// Which operation failed.
    pub operation: IoOperation,
    /// The original error including any TLS or transport payload.
    pub source: straumr_base::Shared<io::Error>,
}

impl TransportFailure {
    /// Share a permanent I/O failure with all observers of the connection.
    #[must_use]
    pub fn new(operation: IoOperation, error: io::Error) -> Self {
        Self {
            operation,
            source: error.into(),
        }
    }
}

impl std::ops::Deref for TransportFailure {
    type Target = io::Error;
    fn deref(&self) -> &io::Error {
        &self.source
    }
}

impl fmt::Debug for TransportFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportFailure")
            .field("operation", &self.operation)
            .field("cause", &Shown::new(&**self))
            .finish()
    }
}
