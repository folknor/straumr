//! What failed while establishing or configuring a connection.
use std::{fmt, io};
/// Which operation on this host failed during lookup, connection or setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SocketOperation {
    LookupAdmission,
    LookupWorker,
    Create,
    Nonblocking,
    ReadTimeout,
    WriteTimeout,
    ReadLinger,
    Set(OptionName),
    Blocking,
    Register,
    Wait,
    TakeError,
    Connect,
    PeerAddress,
    LocalAddress,
    SelfConnection,
}

/// An abortive close can fail independently of the original port choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketFailure {
    pub operation: SocketOperation,
    pub kind: std::io::ErrorKind,
    pub cleanup: Option<std::io::ErrorKind>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum OptionName {
    Linger,
    NoDelay,
    Keepalive,
    UserTimeout,
}

pub struct SocketError {
    pub operation: SocketOperation,
    pub cause: io::Error,
    pub cleanup: Option<io::Error>,
}
impl SocketError {
    pub fn summary(&self) -> SocketFailure {
        SocketFailure {
            operation: self.operation,
            kind: self.cause.kind(),
            cleanup: self.cleanup.as_ref().map(io::Error::kind),
        }
    }
    pub fn wrap(self) -> io::Error {
        io::Error::new(self.cause.kind(), self)
    }
}
impl fmt::Debug for SocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cleanup = self.cleanup.as_ref();
        f.debug_struct("SocketError")
            .field("operation", &self.operation)
            .field("cause", &straumr_base::Shown::new(&self.cause))
            .field("cleanup", &cleanup.map(|e| straumr_base::Shown::new(e)))
            .finish()
    }
}
impl fmt::Display for SocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "socket operation {:?} failed", self.operation)?;
        if let Some(error) = &self.cleanup {
            write!(f, ", abortive close also failed ({:?})", error.kind())?;
        }
        Ok(())
    }
}
impl std::error::Error for SocketError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
impl straumr_base::QuotesNobody for SocketError {}
impl SocketError {
    /// Only the direct payload. An error from application code may have
    /// unrelated socket operations among its sources.
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}
impl SocketOperation {
    pub fn failed(self, cause: io::Error) -> io::Error {
        SocketError {
            operation: self,
            cause,
            cleanup: None,
        }
        .wrap()
    }
    pub fn check<T>(self, result: io::Result<T>) -> io::Result<T> {
        result.map_err(|cause| self.failed(cause))
    }
}
