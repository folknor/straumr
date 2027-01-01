//! Resource shortages reported directly by the operating system.
use std::io;

#[cfg(unix)]
const EXHAUSTED: &[i32] = &[
    rustix::io::Errno::MFILE.raw_os_error(),
    rustix::io::Errno::NFILE.raw_os_error(),
    rustix::io::Errno::NOBUFS.raw_os_error(),
];
/// Windows has one set of codes for files and processes and another one for sockets.
#[cfg(windows)]
const EXHAUSTED: &[i32] = &[
    4,     // ERROR_TOO_MANY_OPEN_FILES
    1450,  // ERROR_NO_SYSTEM_RESOURCES
    1455,  // ERROR_COMMITMENT_LIMIT
    10024, // WSAEMFILE
    10055, // WSAENOBUFS
];

#[cfg(not(any(unix, windows)))]
const EXHAUSTED: &[i32] = &[];

/// Whether the operation ran out of descriptors, buffers or memory.
/// Callers with labelled errors pass the underlying system error.
#[must_use]
pub fn exhausted(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::OutOfMemory
        || error
            .raw_os_error()
            .is_some_and(|code| EXHAUSTED.contains(&code))
}
