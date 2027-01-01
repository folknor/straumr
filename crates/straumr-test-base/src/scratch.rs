//! Private temporary directories outside the build and checkout.
use std::sync::OnceLock;
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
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
    let target = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from);
    for path in [Some(project), target].into_iter().flatten() {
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
    std::os::unix::net::SocketAddr::from_pathname(root.join("str-ffffffff-ffff/server.sock"))?;
    Ok(root)
}

impl Scratch {
    pub fn new(label: &str) -> Self {
        static ROOT: OnceLock<PathBuf> = OnceLock::new();
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = ROOT.get_or_init(|| {
            let path = std::env::temp_dir();
            scratch_root(&path).unwrap_or_else(|e| panic!("scratch root {}: {e}", path.display()))
        });
        Self::create(root, &NEXT)
            .unwrap_or_else(|e| panic!("scratch {label} in {}: {e}", root.display()))
    }

    fn create(root: &Path, next: &AtomicUsize) -> std::io::Result<Self> {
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
            let path = root.join(format!("str-{:x}-{sequence:x}", std::process::id()));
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

#[test]
fn scratch_rejects_ambiguous_roots_and_exhaustion() {
    assert!(scratch_root(Path::new(".")).is_err());
    assert!(scratch_root(Path::new(env!("CARGO_MANIFEST_DIR"))).is_err());
    let dir = Scratch::new("collisions");
    for n in 0..64 {
        std::fs::write(
            dir.path()
                .join(format!("str-{:x}-{n:x}", std::process::id())),
            [],
        )
        .unwrap();
    }
    let next = AtomicUsize::new(0);
    assert!(Scratch::create(dir.path(), &next).is_err());
    assert_eq!(next.load(Ordering::Relaxed), 64);
    assert_eq!(dir.path().read_dir().unwrap().count(), 64);
    #[cfg(unix)]
    {
        let long = dir.path().join("x".repeat(120));
        std::fs::create_dir(&long).unwrap();
        assert!(scratch_root(&long).is_err());
    }
}
