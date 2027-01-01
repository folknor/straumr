use crate::common::Failure;
use std::{fs::File, io::Write as _, path::PathBuf};
/// A directory created exclusively below the runner's iteration directory.
/// The runner owns the parent, even if setup fails halfway through.
pub struct Iteration(pub PathBuf);

impl Iteration {
    pub fn create(root: impl AsRef<std::path::Path>) -> Result<Self, Failure> {
        let root = root.as_ref();
        debug_assert!(root.is_absolute());
        let root = root
            .canonicalize()
            .map_err(|e| format!("{}: {e}", root.display()))?;
        let child = root.join("instrument");
        let builder = &mut std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(&child)
            .map_err(|e| format!("{}: {e}", child.display()))?;
        Ok(Self(child))
    }
}

impl Drop for Iteration {
    #[expect(clippy::print_stderr, reason = "report benchmark cleanup failure")]
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            if std::thread::panicking() {
                eprintln!("error: removing {}: {error}", self.0.display());
            } else {
                panic!("removing {}: {error}", self.0.display());
            }
        }
    }
}

pub fn write_new(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    File::create_new(path)?.write_all(bytes)
}

#[test]
fn iteration_owns_only_its_child() {
    let root = straumr_test_base::Scratch::new("iteration");
    let keep = root.path().join("remote");
    write_new(&keep, b"original").unwrap();
    let partial = || -> crate::common::Outcome {
        let dir = Iteration::create(root.path())?;
        assert!(Iteration::create(root.path()).is_err());
        write_new(&dir.0.join("local"), b"x").unwrap();
        Err("failed session".into())
    };
    assert!(partial().is_err());
    assert!(!root.path().join("instrument").exists());
    assert!(write_new(&keep, b"other").is_err());
    assert_eq!(std::fs::read(keep).unwrap(), b"original");
}
