//! What a system call failed for. Socket operations preserve the system code.
mod socket;
pub use socket::{OptionName, SocketError, SocketFailure, SocketOperation};
use std::io;

/// Look through our operation labels only, always along the primary cause.
fn primary(mut error: &io::Error) -> &io::Error {
    while let Some(step) = SocketError::of(error) {
        error = &step.cause;
    }
    error
}

/// The system code of the primary cause beneath any socket operation labels.
pub fn raw_os_error(error: &io::Error) -> Option<i32> {
    primary(error).raw_os_error()
}

/// Keep the outer classification even when a terminal timeout was remapped.
/// Follow only host wrappers, never application-provided source chains.
pub fn io_code(error: &io::Error) -> straumr_base::IoCode {
    let cause = primary(error);
    #[cfg(feature = "stream")]
    let cause = {
        let mut inner = cause;
        while let Some(original) = crate::stream::original_failure(inner) {
            inner = primary(original);
        }
        inner
    };
    straumr_base::IoCode {
        kind: error.kind(),
        raw: cause.raw_os_error(),
    }
}

/// Whether the error says that the peer has left, or that nobody is connected.
///
/// A socket reset can arrive as an abort on Windows. A synthetic abort
/// may instead carry our own cancellation or a terminal timeout.
#[must_use]
pub fn departed(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(error.kind(), BrokenPipe | ConnectionReset | NotConnected)
        || (error.kind() == ConnectionAborted && raw_os_error(error).is_some())
}

/// A shortage of descriptors, buffers or memory on this host, whatever was asked of the system:
/// a socket, a file, a name or a process.
#[cfg(feature = "failure")]
#[must_use]
pub fn exhausted(error: &io::Error) -> bool {
    straumr_base::shortage::exhausted(primary(error))
}

#[cfg(all(unix, feature = "failure"))]
const NO_FAMILY: i32 = rustix::io::Errno::AFNOSUPPORT.raw_os_error();
#[cfg(all(windows, feature = "failure"))]
const NO_FAMILY: i32 = 10047; // WSAEAFNOSUPPORT

/// On Unix, EAGAIN can mean a shortage for a call that never reports
/// socket readiness. In particular fork can hit the process limit.
#[cfg(feature = "failure")]
fn shortage(error: &io::Error) -> bool {
    #[cfg(unix)]
    if raw_os_error(error) == Some(rustix::io::Errno::AGAIN.raw_os_error()) {
        return true;
    }
    exhausted(error)
}

/// Whether the host lacked resources to start a process.
#[cfg(feature = "failure")]
#[must_use]
pub fn spawn_exhausted(error: &io::Error) -> bool {
    shortage(error)
}

/// A failed poll can report ENOMEM on Linux, EAGAIN on other Unix
/// systems and WSAENOBUFS on Windows. The driver decides whether it
/// can retry. A failed wake channel is a separate failure.
#[cfg(feature = "failure")]
#[must_use]
pub fn poll_shortage(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock || shortage(error)
}

/// Whether this host does without that kind of address, such as one whose kernel has
/// no IPv6.
#[cfg(feature = "failure")]
#[must_use]
pub fn no_family(error: &io::Error) -> bool {
    raw_os_error(error) == Some(NO_FAMILY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(unix, feature = "failure"))]
    const EXHAUSTED: &[i32] = &[
        rustix::io::Errno::MFILE.raw_os_error(),
        rustix::io::Errno::NFILE.raw_os_error(),
        rustix::io::Errno::NOBUFS.raw_os_error(),
        rustix::io::Errno::NOMEM.raw_os_error(),
    ];
    #[cfg(all(windows, feature = "failure"))]
    const EXHAUSTED: &[i32] = &[4, 1450, 1455, 10024, 10055];

    #[cfg(feature = "failure")]
    #[test]
    fn local_shortages() {
        assert!(no_family(&io::Error::from_raw_os_error(NO_FAMILY)));
        assert!(!no_family(&io::Error::from_raw_os_error(EXHAUSTED[0])));
        for &code in EXHAUSTED {
            assert!(exhausted(&io::Error::from_raw_os_error(code)));
        }
        assert!(exhausted(&io::ErrorKind::OutOfMemory.into()));
        assert!(!exhausted(&io::ErrorKind::NotFound.into()));
    }

    #[cfg(feature = "failure")]
    #[test]
    fn operations_keep_the_primary_code() {
        let op = SocketOperation::Set(OptionName::Keepalive);
        for code in EXHAUSTED.iter().copied().chain([NO_FAMILY]) {
            let error = op.failed(op.failed(io::Error::from_raw_os_error(code)));
            assert_eq!(raw_os_error(&error), Some(code));
            assert_eq!(exhausted(&error), code != NO_FAMILY);
            assert_eq!(no_family(&error), code == NO_FAMILY);
        }
        #[cfg(windows)]
        assert!(poll_shortage(&io::Error::from_raw_os_error(10055)));
        #[cfg(unix)]
        {
            let again = io::Error::from(rustix::io::Errno::AGAIN);
            assert!(spawn_exhausted(&again) && poll_shortage(&again));
            assert!(!exhausted(&again));
        }
        assert!(!spawn_exhausted(&io::ErrorKind::WouldBlock.into()));
        assert!(!poll_shortage(&io::ErrorKind::InvalidInput.into()));
    }

    #[test]
    fn socket_diagnostics_keep_both_codes_separate() {
        let operation = SocketOperation::Connect;
        let error = SocketError {
            operation,
            cause: operation.failed(io::Error::from_raw_os_error(24)).into(),
            cleanup: Some(io::Error::from_raw_os_error(13).into()),
        };
        let report = error.summary();
        assert_eq!(report.kind.raw, Some(24));
        assert_eq!(report.cleanup.unwrap().raw, Some(13));
    }

    #[cfg(all(unix, feature = "stream"))]
    #[test]
    fn final_reports_keep_the_outer_kind_and_the_inner_code() {
        use io::ErrorKind::{ConnectionAborted, Other};
        use rustix::io::Errno;
        let op = SocketOperation::Wait;
        for (errno, kind) in [(Errno::TIMEDOUT, ConnectionAborted), (Errno::INTR, Other)] {
            let error = op.failed(crate::stream::conclude(op.failed(errno.into())));
            assert_eq!(
                io_code(&error),
                straumr_base::IoCode {
                    kind,
                    raw: Some(errno.raw_os_error())
                }
            );
            assert_eq!(io_code(&io::Error::other(error)).raw, None);
        }
    }

    #[test]
    fn local_aborts_are_not_departures() {
        use io::ErrorKind;
        #[cfg(feature = "stream")]
        assert!(!departed(&crate::stream::over(ErrorKind::TimedOut.into())));
        assert!(!departed(&ErrorKind::ConnectionAborted.into()));
        assert!(departed(&ErrorKind::ConnectionReset.into()));
    }
}
