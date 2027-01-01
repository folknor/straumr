//! Whose failure the error of a system call is. They ask for the code or the kind of the error
//! itself, so ask before it is wrapped.
use std::io;

/// Whether the error says that the peer has left, or that nobody is connected.
///
/// A socket reset can arrive as an abort on Windows. A synthetic abort
/// may instead carry our own cancellation or a terminal timeout.
#[must_use]
pub fn departed(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(error.kind(), BrokenPipe | ConnectionReset | NotConnected)
        || (error.kind() == ConnectionAborted && error.raw_os_error().is_some())
}

#[cfg(all(unix, feature = "failure"))]
const EXHAUSTED: &[i32] = &[
    rustix::io::Errno::MFILE.raw_os_error(),
    rustix::io::Errno::NFILE.raw_os_error(),
    rustix::io::Errno::NOBUFS.raw_os_error(),
];
/// Windows has one set of codes for files and processes and another one for sockets.
#[cfg(all(windows, feature = "failure"))]
const EXHAUSTED: &[i32] = &[
    4,     // ERROR_TOO_MANY_OPEN_FILES
    1450,  // ERROR_NO_SYSTEM_RESOURCES
    1455,  // ERROR_COMMITMENT_LIMIT
    10024, // WSAEMFILE
    10055, // WSAENOBUFS
];

/// A shortage of descriptors, buffers or memory on this host, whatever was asked of the system:
/// a socket, a file, a name or a process.
#[cfg(feature = "failure")]
#[must_use]
pub fn exhausted(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::OutOfMemory
        || error
            .raw_os_error()
            .is_some_and(|code| EXHAUSTED.contains(&code))
}

#[cfg(all(unix, feature = "failure"))]
const NO_FAMILY: i32 = rustix::io::Errno::AFNOSUPPORT.raw_os_error();
#[cfg(all(windows, feature = "failure"))]
const NO_FAMILY: i32 = 10047; // WSAEAFNOSUPPORT

/// Whether this host does without that kind of address, such as one whose kernel has
/// no IPv6.
#[cfg(feature = "failure")]
#[must_use]
pub fn no_family(error: &io::Error) -> bool {
    error.raw_os_error() == Some(NO_FAMILY)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn local_aborts_are_not_departures() {
        use io::ErrorKind;
        #[cfg(feature = "stream")]
        assert!(!departed(&crate::stream::over(ErrorKind::TimedOut.into())));
        assert!(!departed(&ErrorKind::ConnectionAborted.into()));
        assert!(departed(&ErrorKind::ConnectionReset.into()));
    }
}
