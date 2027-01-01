//! Portable test fixtures for every layer, including the unit tests of straumr-base.
#![deny(unsafe_code)]

#[allow(unsafe_code)]
mod counting;
pub use counting::{Counting, Heap, Measured, allocation_requests, live_bytes, measure};
#[allow(unsafe_code)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub mod freed;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
fn freed_memory_evidence_unavailable() {
    skipped("freed-memory inspection requires x86_64 or aarch64");
}

mod full;
mod hex;
#[cfg(target_os = "linux")]
pub mod limits;
pub mod pem;
pub mod random;
mod scratch;
mod settings;
mod tools;
pub use full::{Connection, Room, arrived, fill};
pub use hex::{from_hex, from_hex_vec};
pub use scratch::Scratch;
pub use settings::{Setting, fixtures, required_path};
pub use tools::{HostProgram, HostTool, executable, lacking, test_peer};

const SKIP_PREFIX: &str = "SKIPPED:";

#[test]
fn capture_skip_protocol() {
    use std::io::Write as _;
    writeln!(std::io::stderr(), "capture-v1 {SKIP_PREFIX}").expect("record skip protocol");
}

/// Direct stderr bypasses libtest capture. Nextest can hide passing tests' output.
pub fn skipped(reason: impl std::fmt::Display) {
    use std::io::Write;
    writeln!(std::io::stderr(), "{SKIP_PREFIX} {reason}").expect("record skipped test");
}

/// The Linux SFTP driver tests require the notification path even on hosts
/// where normal use could fall back to periodic checks.
#[cfg(target_os = "linux")]
pub fn require_process_descriptors() {
    rustix::process::pidfd_open(
        rustix::process::getpid(),
        rustix::process::PidfdFlags::empty(),
    )
    .expect("test requires Linux 5.3 or newer with permission to open process descriptors");
}

/// Check the host independently of a resolver adapter under test.
pub fn require_loopback_lookup() {
    use std::net::ToSocketAddrs;
    assert!(
        ("localhost", 0)
            .to_socket_addrs()
            .expect("test host must resolve localhost")
            .any(|a| a.ip().is_loopback()),
        "test host needs a loopback address for localhost"
    );
}

/// Count Linux task names as bytes, including names truncated within a UTF-8 character.
pub fn count_threads(matches: impl Fn(&[u8]) -> bool) -> std::io::Result<usize> {
    let mut count = 0;
    for task in std::fs::read_dir("/proc/self/task")? {
        let path = task?.path();
        match std::fs::read(path.join("comm")) {
            Ok(name) => {
                count += usize::from(matches(name.strip_suffix(b"\n").unwrap_or(&name)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.try_exists()? => (),
            Err(e) => return Err(e),
        }
    }
    Ok(count)
}
