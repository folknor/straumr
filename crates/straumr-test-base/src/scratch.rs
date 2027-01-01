//! Private temporary directories outside the build and checkout.
use std::sync::OnceLock;
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

/// A directory of the test alone, removed when this is dropped. If that does not work, the test
/// fails.
///
/// Windows removes no directory that is the working directory of a process, or that holds a file
/// which a program has opened without sharing its removal. So every process that uses this one has
/// to be over by then: `output` waits for it, and one that is killed has to be waited for too.
/// What it starts itself inherits the working directory, and the test cannot wait for that. If
/// such a descendant can outlive its parent, start the parent elsewhere, and have the descendant
/// speak with the test over a socket.
pub struct Scratch(PathBuf);

fn scratch_root(root: &Path) -> std::io::Result<PathBuf> {
    use std::io::{Error, ErrorKind};
    if !root.is_absolute() || !root.metadata()?.is_dir() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "expected an absolute scratch directory",
        ));
    }
    let root = root.canonicalize()?;
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // Cargo config need not be in the environment. The running test is
    // in PROFILE/deps and this crate's OUT_DIR in PROFILE/build/PKG/out.
    // Check both trees since Cargo can put them on different volumes.
    let exe = std::env::current_exe()?;
    let target = exe
        .parent()
        .filter(|dir| dir.ends_with("deps"))
        .and_then(|dir| dir.ancestors().nth(2));
    let out = Path::new(env!("OUT_DIR"));
    let configured = [
        std::env::var_os("CARGO_TARGET_DIR"),
        std::env::var_os("CARGO_BUILD_TARGET_DIR"),
        std::env::var_os("CARGO_BUILD_BUILD_DIR"),
    ];
    let builds = configured.iter().flatten().map(|path| project.join(path));
    for path in [
        Some(project.as_path()),
        Some(&project.join("target")),
        target,
        out.ancestors().nth(4),
    ]
    .into_iter()
    .flatten()
    .map(Path::to_owned)
    .chain(builds)
    {
        match path.canonicalize() {
            Ok(base) if root.starts_with(&base) => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "scratch inside checkout or build",
                ));
            }
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    #[cfg(unix)]
    std::os::unix::net::SocketAddr::from_pathname(root.join("sffffffff-ffffffff/server.sock"))?;
    Ok(root)
}

impl Scratch {
    pub fn new(label: &str) -> Self {
        static ROOT: OnceLock<PathBuf> = OnceLock::new();
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = ROOT.get_or_init(|| {
            let path = std::env::var_os(crate::settings::SCRATCH)
                .map_or_else(std::env::temp_dir, PathBuf::from);
            scratch_root(&path).unwrap_or_else(|e| panic!("scratch root {}: {e}", path.display()))
        });
        Self::create(root, &NEXT)
            .unwrap_or_else(|e| panic!("scratch {label} in {}: {e}", root.display()))
    }

    fn create(root: &Path, next: &AtomicU32) -> std::io::Result<Self> {
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        for _ in 0..64 {
            let sequence = next.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!("s{:x}-{sequence:x}", std::process::id()));
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "64 scratch names in use",
        ))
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

#[cfg(test)]
mod tests;
