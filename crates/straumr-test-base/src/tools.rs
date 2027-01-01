//! Host programs and the versions required by the test suites.
use crate::skipped;
use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

struct Tool {
    name: &'static str,
    hints: &'static [&'static str],
    check: fn(&Path),
    selected: OnceLock<Result<Option<PathBuf>, String>>,
}

impl Tool {
    const fn new(name: &'static str) -> Self {
        Self {
            name,
            hints: &[],
            check: |_| {},
            selected: OnceLock::new(),
        }
    }

    fn resolve(&self, search: Option<&std::ffi::OsStr>) -> Result<Option<PathBuf>, String> {
        self.selected
            .get_or_init(|| {
                let mut file = PathBuf::from(self.name);
                if cfg!(windows) {
                    file.set_extension("exe");
                }
                let paths = search
                    .into_iter()
                    .flat_map(std::env::split_paths)
                    .filter(|p| p.is_absolute())
                    .chain(self.hints.iter().map(PathBuf::from));
                let mut refused = None;
                for dir in paths {
                    let path = dir.join(&file);
                    match executable(&path) {
                        Ok(()) => {
                            (self.check)(&path);
                            return Ok(Some(path));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            refused.get_or_insert_with(|| format!("{}: {e}", path.display()));
                        }
                    }
                }
                if let Some(reason) = refused {
                    return Err(format!("cannot run {}: {reason}", self.name));
                }
                Ok(None)
            })
            .clone()
    }
}

pub fn executable(path: &Path) -> std::io::Result<()> {
    if !path.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a regular executable file",
        ));
    }
    #[cfg(unix)]
    rustix::fs::access(path, rustix::fs::Access::EXEC_OK)?;
    Ok(())
}

macro_rules! host_tools {
    ($( $(#[$attr:meta])* $id:ident => ($required:literal, $tool:expr), )+) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum HostTool { $($(#[$attr])* $id,)+ }

        impl HostTool {
            #[cfg(all(test, unix))]
            const ALL: &'static [(Self, bool)] = &[
                $($(#[$attr])* (Self::$id, $required),)+
            ];

            fn tool(self) -> &'static Tool {
                match self {
                    $($(#[$attr])* Self::$id => {
                        static ENTRY: Tool = $tool;
                        &ENTRY
                    },)+
                }
            }
        }
    };
}

// Whether the Unix gate requires the program, and where to find it.
host_tools! {
    OpenSsl => (true, Tool {
            check: check_openssl,
            name: "openssl",
            hints: &[],
            selected: OnceLock::new(),
        }),
    Sshd => (true, Tool {
            hints: &["/usr/sbin"],
            name: "sshd",
            check: |_| {},
            selected: OnceLock::new(),
        }),
    SftpServer => (true, Tool {
            hints: &[
                "/usr/lib/openssh",
                "/usr/lib/ssh",
                "/usr/libexec/openssh",
                "/usr/libexec",
            ],
            name: "sftp-server",
            check: |_| {},
            selected: OnceLock::new(),
        }),
    Cat => (false, Tool::new("cat")),
    Cp => (false, Tool::new("cp")),
    Curl => (true, Tool::new("curl")),
    Gzip => (true, Tool::new("gzip")),
    Icacls => (false, Tool::new("icacls")),
    Id => (false, Tool::new("id")),
    Ip => (false, Tool::new("ip")),
    Kill => (false, Tool::new("kill")),
    Mkdir => (false, Tool::new("mkdir")),
    Mkfifo => (false, Tool::new("mkfifo")),
    Mount => (false, Tool::new("mount")),
    Nc => (false, Tool::new("nc")),
    Node => (true, Tool::new("node")),
    Sh => (false, Tool::new("sh")),
    Sleep => (false, Tool::new("sleep")),
    Ssh => (true, Tool::new("ssh")),
    SshKeygen => (true, Tool::new("ssh-keygen")),
    True => (false, Tool::new("true")),
    Unshare => (false, Tool::new("unshare")),
    Valgrind => (false, Tool::new("valgrind")),
    Xcrun => (false, Tool::new("xcrun")),
    Zstd => (true, Tool::new("zstd")),
    #[cfg(test)]
    StraumrAbsentPeer => (false, Tool::new("straumr-absent-peer")),
}

impl HostTool {
    fn find(self) -> Result<Option<PathBuf>, String> {
        static PATH: OnceLock<Option<std::ffi::OsString>> = OnceLock::new();
        let path = PATH.get_or_init(|| std::env::var_os("PATH"));
        self.tool().resolve(path.as_deref())
    }

    /// Bench drivers report missing or inaccessible tools as host failures.
    /// An installed program that fails its mandatory version check still
    /// aborts the test, including a failed OpenSSL version command.
    pub fn try_path(self) -> Result<PathBuf, String> {
        self.find()?.ok_or_else(|| missing(self.tool().name))
    }

    #[track_caller]
    pub fn path(self) -> PathBuf {
        self.try_path().unwrap_or_else(|e| panic!("{e}"))
    }

    #[track_caller]
    pub fn command(self) -> Command {
        Command::new(self.path())
    }
}

/// The oldest OpenSSL that every test can use: docs/test-environment.md says why.
const OPENSSL: (u32, u32) = (3, 6);

/// An executable resolved once, even when a test starts several processes.
pub struct HostProgram(PathBuf);

impl HostProgram {
    pub fn checked(&self, dir: &Path, args: &[&str], max_stdout: usize) -> Vec<u8> {
        straumr_test_wait::child::checked(self.command().current_dir(dir).args(args), max_stdout)
    }

    pub fn command(&self) -> Command {
        Command::new(&self.0)
    }
}

/// Cross-platform tests skip a missing program on Windows alone, see [`lacking`]. A
/// program that is there and does not work fails the test on every platform.
#[track_caller]
pub fn test_peer(tool: HostTool) -> Option<HostProgram> {
    let Some(path) = tool.find().unwrap_or_else(|e| panic!("{e}")) else {
        lacking(missing(tool.tool().name));
        return None;
    };
    Some(HostProgram(path))
}

/// For what a cross-platform test needs of the host and does not find: a program, or a
/// feature that some builds of the program are without. On Windows this says so and
/// returns, and the test goes on without it. Everywhere else it fails the test, since
/// nextest can hide what a test that passed had skipped.
#[track_caller]
pub fn lacking(what: impl std::fmt::Display) {
    if cfg!(windows) {
        skipped(what);
    } else {
        panic!("{what}");
    }
}

fn missing(tool: &str) -> String {
    format!("required host program {tool} is missing")
}

fn check_openssl(path: &Path) {
    let bytes = straumr_test_wait::child::checked(Command::new(path).arg("version"), 4096);
    let said = String::from_utf8_lossy(&bytes);
    if let Some(why) = refuse_openssl_version(path, said.trim()) {
        panic!("{why}");
    }
}

fn refuse_openssl_version(path: &Path, said: &str) -> Option<String> {
    let new_enough = openssl_version(said).is_some_and(|version| version >= OPENSSL);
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

#[cfg(test)]
mod tests;
