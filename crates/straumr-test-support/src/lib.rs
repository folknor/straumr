//! Host dependencies, filesystem isolation, connected peers, closed ports, a
//! clock moved by hand, hang guards, allocation counts, hex and streams of
//! numbers for workspace tests.
#![deny(unsafe_code)]

#[allow(unsafe_code)]
mod counting;
pub use counting::{Counting, Heap, Measured, allocations, live_bytes, measure};

mod clock;
mod hex;
mod machine;
mod net;
mod peer;
pub mod random;
mod wait;
pub use clock::{AskedClock, HandClock, SkewedClock};
pub use hex::{from_hex, from_hex_vec};
pub use machine::{is_test_machine, on_test_machine};
pub use net::ClosedPort;
pub use peer::{Peer, accept_until};
pub use wait::{eventually, guarded, patience, watched};

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

fn find(tool: &str) -> Option<PathBuf> {
    let extra: &[&str] = match tool {
        "sshd" => &["/usr/sbin"],
        "sftp-server" => &[
            "/usr/lib/openssh",
            "/usr/lib/ssh",
            "/usr/libexec/openssh",
            "/usr/libexec",
        ],
        _ => &[],
    };
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut name = PathBuf::from(tool);
    if cfg!(windows) {
        name.set_extension("exe");
    }
    std::env::split_paths(&path)
        .chain(extra.iter().map(PathBuf::from))
        .map(|dir| dir.join(&name))
        .find_map(|path| {
            let metadata = path.metadata().ok()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o111 == 0 {
                    return None;
                }
            }
            if !metadata.is_file() {
                return None;
            }
            std::path::absolute(path).ok()
        })
}

#[track_caller]
pub fn require_path(tool: &str) -> PathBuf {
    find(tool).unwrap_or_else(|| panic!("required host program {tool} is missing"))
}

/// The oldest OpenSSL that every test can use: docs/test-environment.md says why.
const OPENSSL: (u32, u32) = (3, 6);

/// The program, ready for arguments. An `openssl` that is too old, or another
/// project's under that name, fails here, and not later with a message that
/// reads like a fault of ours.
#[track_caller]
pub fn require_peer(tool: &str) -> Command {
    let path = require_path(tool);
    if tool == "openssl" {
        static REFUSED: OnceLock<Option<String>> = OnceLock::new();
        if let Some(why) = REFUSED.get_or_init(|| refuse_openssl(&path)) {
            panic!("{why}");
        }
    }
    Command::new(path)
}

fn refuse_openssl(path: &Path) -> Option<String> {
    let said = match Command::new(path).arg("version").output() {
        Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        Err(error) => return Some(format!("{} does not run: {error}", path.display())),
    };
    let new_enough = openssl_version(&said).is_some_and(|version| version >= OPENSSL);
    (!new_enough).then(|| {
        let (major, minor) = OPENSSL;
        let path = path.display();
        format!("the tests need OpenSSL {major}.{minor} or later, and {path} is {said:?}")
    })
}

/// Major and minor of what `openssl version` prints, if it is OpenSSL.
fn openssl_version(said: &str) -> Option<(u32, u32)> {
    let mut numbers = said
        .strip_prefix("OpenSSL ")?
        .split_whitespace()
        .next()?
        .split('.');
    Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
}

#[test]
fn an_openssl_is_judged_by_its_version_line() {
    for (said, version) in [
        (
            "OpenSSL 3.6.0 1 Oct 2025 (Library: OpenSSL 3.6.0 1 Oct 2025)",
            Some((3, 6)),
        ),
        ("OpenSSL 3.10.1 1 Jan 2030", Some((3, 10))),
        ("OpenSSL 1.1.1w  11 Sep 2023", Some((1, 1))),
        ("LibreSSL 4.1.0", None),
        ("", None),
    ] {
        assert_eq!(openssl_version(said), version, "{said}");
    }
    assert!((3, 5) < OPENSSL && (3, 10) > OPENSSL && (4, 0) > OPENSSL);
}

pub fn has_peer(tool: &str) -> bool {
    if find(tool).is_some() {
        return true;
    }
    skipped(format_args!("host program {tool} is missing"));
    false
}

/// Direct stderr writes stay visible under libtest's default capture and in CI.
pub fn skipped(reason: impl std::fmt::Display) {
    use std::io::Write;
    drop(writeln!(std::io::stderr(), "SKIPPED: {reason}"));
}

fn required_path(name: &str) -> PathBuf {
    match std::env::var_os(name) {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => panic!("set {name} to a nonempty path, see docs/test-environment.md"),
    }
}

pub fn limbo_json() -> PathBuf {
    required_path("STRAUMR_LIMBO_JSON")
}

pub fn survey_hosts() -> PathBuf {
    required_path("STRAUMR_SURVEY_HOSTS")
}

pub fn survey_groups() -> Option<String> {
    match std::env::var("STRAUMR_SURVEY_GROUPS") {
        Ok(names) => Some(names),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => panic!("STRAUMR_SURVEY_GROUPS: {error}"),
    }
}

pub fn fixtures(manifest_dir: &str) -> PathBuf {
    match std::env::var_os("STRAUMR_TEST_ROOT") {
        Some(root) => {
            assert!(
                !root.is_empty(),
                "STRAUMR_TEST_ROOT must name a fixture directory"
            );
            PathBuf::from(root)
        }
        None => PathBuf::from(manifest_dir),
    }
}

pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        loop {
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("str-{:x}-{sequence:x}", std::process::id()));
            match builder.create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    eprintln!("scratch {label}: skipping existing {}", path.display());
                }
                Err(error) => panic!(
                    "cannot create test scratch directory {}: {error}",
                    path.display()
                ),
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            if error.kind() == std::io::ErrorKind::NotFound {
                return;
            }
            if std::thread::panicking() {
                use std::io::Write;
                drop(writeln!(
                    std::io::stderr(),
                    "cleanup {}: {error}",
                    self.0.display()
                ));
            } else {
                panic!(
                    "cannot remove scratch directory {}: {error}",
                    self.0.display()
                );
            }
        }
    }
}

/// Those that the gate needs. Valgrind is for a test that is started by hand, and
/// `xcrun` is there on macOS alone. Both fail by name where they are asked for.
#[cfg(all(test, unix))]
#[test]
fn host_peers_are_installed() {
    for tool in [
        "openssl",
        "curl",
        "node",
        "gzip",
        "zstd",
        "ssh",
        "sshd",
        "ssh-keygen",
        "sftp-server",
    ] {
        drop(require_path(tool));
    }
}

#[test]
fn scratch_directories_are_isolated_and_removed() {
    let first = Scratch::new("cleanup");
    let second = Scratch::new("cleanup");
    let path = first.path().to_owned();
    assert_ne!(path, second.path());
    std::fs::write(path.join("file"), b"test output").unwrap();
    drop(first);
    assert!(!path.exists());
    assert!(second.path().is_dir());
}

#[test]
fn scratch_label_does_not_consume_socket_path_space() {
    let scratch = Scratch::new(&"long".repeat(100));
    assert!(scratch.path().is_dir());
}
