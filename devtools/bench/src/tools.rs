//! Host programs used by measured workloads and their isolation setup.
use std::{
    env,
    ffi::{OsStr, OsString},
    io,
    path::{Path, PathBuf},
    sync::OnceLock,
};

pub static SH: Tool = Tool::new("sh", &[]);
pub static SFTP_SERVER: Tool = Tool::new(
    "sftp-server",
    &[
        "/usr/lib/openssh",
        "/usr/lib/ssh",
        "/usr/libexec/openssh",
        "/usr/libexec",
    ],
);
#[cfg(target_os = "linux")]
pub static UNSHARE: Tool = Tool::new("unshare", &[]);
#[cfg(target_os = "linux")]
pub static IP: Tool = Tool::new("ip", &[]);
#[cfg(target_os = "linux")]
pub static SLEEP: Tool = Tool::new("sleep", &[]);
#[cfg(target_os = "linux")]
pub static MOUNT: Tool = Tool::new("mount", &[]);
#[cfg(target_os = "linux")]
pub static MKDIR: Tool = Tool::new("mkdir", &[]);
#[cfg(target_os = "linux")]
pub static CP: Tool = Tool::new("cp", &[]);

pub struct Tool {
    name: &'static str,
    hints: &'static [&'static str],
    selected: OnceLock<Result<PathBuf, String>>,
}

impl Tool {
    const fn new(name: &'static str, hints: &'static [&'static str]) -> Self {
        Self {
            name,
            hints,
            selected: OnceLock::new(),
        }
    }

    // Repeated session opens must not measure PATH searches.
    pub fn path(&self) -> Result<PathBuf, String> {
        static PATH: OnceLock<Option<OsString>> = OnceLock::new();
        self.selected
            .get_or_init(|| self.resolve(PATH.get_or_init(|| env::var_os("PATH")).as_deref()))
            .clone()
    }

    fn resolve(&self, search: Option<&OsStr>) -> Result<PathBuf, String> {
        let file = format!("{}{}", self.name, env::consts::EXE_SUFFIX);
        let dirs = search
            .into_iter()
            .flat_map(env::split_paths)
            .chain(self.hints.iter().map(PathBuf::from))
            .filter(|p| p.is_absolute());
        let mut refused = None;
        for dir in dirs {
            let path = dir.join(&file);
            match executable(&path) {
                Ok(()) => return Ok(path),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    refused.get_or_insert_with(|| format!("cannot run {}: {e}", path.display()));
                }
            }
        }
        Err(refused.unwrap_or_else(|| format!("required host program {} is missing", self.name)))
    }
}

pub fn executable(path: &Path) -> io::Result<()> {
    if !path.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular executable file",
        ));
    }
    #[cfg(unix)]
    rustix::fs::access(path, rustix::fs::Access::EXEC_OK)?;
    Ok(())
}

#[test]
fn lookup_skips_relative_and_unusable_entries() {
    use straumr_test_base::{Scratch, program};
    let scratch = Scratch::new("bench-path");
    let dir = scratch.path();
    let tool = Tool::new("peer", &[]);
    let name = format!("peer{}", env::consts::EXE_SUFFIX);
    std::fs::create_dir(dir.join(&name)).unwrap();
    let bad = env::join_paths([Path::new(""), Path::new("."), dir]).unwrap();
    assert!(
        tool.resolve(Some(&bad))
            .unwrap_err()
            .contains("regular executable")
    );
    let good = dir.join("bin");
    std::fs::create_dir(&good).unwrap();
    let peer = program::install(good.join(name), &[]);
    let search = env::join_paths([dir, &good]).unwrap();
    assert_eq!(tool.resolve(Some(&search)).unwrap(), peer);
    assert!(tool.resolve(None).is_err());
}
