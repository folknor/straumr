//! Host programs and the versions required by the test suites.
#[cfg(test)]
use crate::Scratch;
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
            #[cfg(test)]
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

#[cfg(unix)]
#[test]
fn an_openssl_that_fails_is_refused_whatever_it_says() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = Scratch::new("host-tools");
    let tool = || Tool {
        check: check_openssl,
        name: "openssl",
        hints: &[],
        selected: OnceLock::new(),
    };
    assert!(tool().resolve(None).unwrap().is_none());
    assert!(
        tool()
            .resolve(Some(std::ffi::OsStr::new(":.:relative")))
            .unwrap()
            .is_none()
    );
    let named = |name: &str, end: &str| {
        let dir = root.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        let script = dir.join("openssl");
        std::fs::write(&script, format!("#!/bin/sh\necho OpenSSL 3.6.0\n{end}\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    };
    let good = named("good", "exit 0");
    let bad = named("bad", "exit 1");
    let killed = named("killed", "kill -TERM $$");
    let denied = named("denied", "exit 0");
    std::fs::set_permissions(
        denied.join("openssl"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(tool().resolve(Some(denied.as_os_str())).is_err());
    let selected = tool();
    let path = std::env::join_paths([&good, &bad]).unwrap();
    assert_eq!(
        selected.resolve(Some(&path)).unwrap(),
        Some(good.join("openssl"))
    );
    for other in [bad, killed] {
        assert_eq!(
            selected.resolve(Some(other.as_os_str())).unwrap(),
            Some(good.join("openssl"))
        );
        assert!(std::panic::catch_unwind(|| tool().resolve(Some(other.as_os_str()))).is_err());
    }
}

#[test]
#[cfg_attr(not(windows), should_panic(expected = "a feature is missing"))]
fn what_the_host_lacks_is_optional_only_on_windows() {
    lacking("a feature is missing");
}

#[test]
#[cfg_attr(
    not(windows),
    should_panic(expected = "required host program straumr-absent-peer is missing")
)]
fn a_missing_test_peer_is_optional_only_on_windows() {
    assert!(test_peer(HostTool::StraumrAbsentPeer).is_none());
}

#[cfg(all(test, unix))]
#[test]
fn host_peers_are_installed() {
    #[cfg(target_os = "linux")]
    crate::require_process_descriptors();
    executable(Path::new("/bin/sh")).expect("Unix fixtures use /bin/sh");
    let scratch = Scratch::new("script");
    let script = scratch.path().join("probe");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        Command::new(&script)
            .status()
            .expect("test scratch must allow executable scripts")
            .success()
    );
    for &(tool, required) in HostTool::ALL {
        if required {
            drop(tool.path());
        }
    }
}
