//! Host dependencies, filesystem isolation, connected peers, closed ports and a
//! clock moved by hand for workspace tests.
#![forbid(unsafe_code)]

mod clock;
mod net;
mod peer;
pub use clock::HandClock;
pub use net::ClosedPort;
pub use peer::{Peer, accept_until};

use std::path::{Path, PathBuf};
use std::process::Command;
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

#[track_caller]
pub fn require_peer(tool: &str) -> Command {
    Command::new(require_path(tool))
}

pub fn has_peer(tool: &str) -> bool {
    if find(tool).is_some() {
        return true;
    }
    // Direct stderr writes stay visible under libtest's default capture.
    use std::io::Write;
    drop(writeln!(
        std::io::stderr(),
        "SKIPPED: host program {tool} is missing"
    ));
    false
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
