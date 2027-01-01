//! Host dependencies, filesystem isolation, a clock moved by hand, Tokio time that stands still,
//! the dates of certificates, hang guards, allocation counts, a look at what is freed,
//! the diagnostics of a thread or child process, hex and streams of numbers for workspace tests.
//! The HTTP references here are shared
//! by conformance tests and drivers without depending on any HTTP implementation.
#![deny(unsafe_code)]

#[allow(unsafe_code)]
mod counting;
pub use counting::{Counting, Heap, Measured, allocations, live_bytes, measure};
#[allow(unsafe_code)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub mod freed;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
fn freed_memory_evidence_unavailable() {
    skipped("freed-memory inspection requires x86_64 or aarch64");
}

mod clock;
pub mod codings;
pub mod compiler;
pub use straumr_test_wait::panic_text;
mod dates;
mod full;
pub mod guide;
mod hex;
pub mod hpack;
pub mod http1;
pub mod http2;
pub mod http_date;
#[cfg(target_os = "linux")]
pub mod limits;
mod machine;
pub mod multipart;
#[cfg(feature = "observer")]
mod observed;
#[cfg(feature = "observer")]
pub mod process_events;

/// Generate the harness name and its exact child filter together.
#[macro_export]
macro_rules! isolated_test {
    ($name:ident, $work:path) => {
        $crate::isolated_test!($name, $work, $crate::patience());
    };
    ($name:ident, $work:path, $limit:expr) => {
        #[test]
        fn $name() {
            let full = concat!(module_path!(), "::", stringify!($name));
            $crate::child::isolated(full.split_once("::").unwrap().1, $limit, $work);
        }
    };
}
pub mod pem;
pub mod random;
pub use clock::{HandClock, Mover, Readings, SleepMark, Wait};
pub use dates::{
    EXPIRED, FIXTURE, UnixValidity, VALID_FROM, VALID_UNTIL, recent_at, recent_validity,
};
pub use full::{Connection, Room, arrived, fill};
pub use hex::{from_hex, from_hex_vec};
pub use machine::{TEST_ROOT, bundle, is_test_machine, on_test_machine, with_bundle};
#[cfg(feature = "observer")]
pub use observed::{observe, observed, observed_as};
// How a test waits, for every crate that can use this one.
pub use straumr_test_wait::{
    Guard, Progress, Unfinished, WhenWoken, child, end_of, eventually, guarded, hostile, joined,
    patience, watched, when_woken,
};
#[cfg(feature = "tokio")]
pub use straumr_test_wait::{
    Supervised, eventually_async, join_woken, paused, supervised, with_peers, woken_within,
};

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Clear both common spellings before supplying the values of the case.
pub fn child_with_environment<'a>(
    test: &str,
    case: &str,
    clear: impl IntoIterator<Item = &'a str>,
    values: &[(&str, &str)],
) -> Command {
    let mut cmd = child::command(test, case);
    for name in clear {
        cmd.env_remove(name).env_remove(name.to_ascii_lowercase());
    }
    cmd.envs(values.iter().copied());
    cmd
}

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

fn selected_path(name: &str, value: std::ffi::OsString) -> PathBuf {
    assert!(
        !value.is_empty(),
        "empty {name}, see docs/test-environment.md"
    );
    std::path::absolute(value).unwrap_or_else(|error| panic!("resolving {name}: {error}"))
}

fn required_path(name: &str) -> PathBuf {
    let path = std::env::var_os(name)
        .unwrap_or_else(|| panic!("set {name}, see docs/test-environment.md"));
    selected_path(name, path)
}

pub fn limbo_json() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| required_path("STRAUMR_LIMBO_JSON"))
        .clone()
}

pub fn survey_hosts() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| required_path("STRAUMR_SURVEY_HOSTS"))
        .clone()
}

pub fn survey_groups() -> Option<String> {
    static GROUPS: OnceLock<Option<String>> = OnceLock::new();
    GROUPS
        .get_or_init(|| match std::env::var("STRAUMR_SURVEY_GROUPS") {
            Ok(names) => {
                assert!(
                    names.split(',').all(|name| !name.trim().is_empty()),
                    "empty survey group"
                );
                Some(names)
            }
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => panic!("STRAUMR_SURVEY_GROUPS: {error}"),
        })
        .clone()
}

pub fn fixtures(manifest_dir: &str) -> PathBuf {
    static ROOT: OnceLock<Option<PathBuf>> = OnceLock::new();
    const NAME: &str = "STRAUMR_TEST_ROOT";
    ROOT.get_or_init(|| std::env::var_os(NAME).map(|root| selected_path(NAME, root)))
        .clone()
        .unwrap_or_else(|| PathBuf::from(manifest_dir))
}

#[test]
fn selected_paths_are_absolute_and_nonempty() {
    assert!(selected_path("fixture", "relative".into()).is_absolute());
    assert!(std::panic::catch_unwind(|| selected_path("fixture", "".into())).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        let raw = std::ffi::OsString::from_vec(vec![0xff]);
        assert!(selected_path("fixture", raw.clone()).ends_with(raw));
    }
}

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

/// Delay before the SFTP test descendant checks its inherited stderr.
pub const HEIR_PAUSE: std::time::Duration = std::time::Duration::from_millis(500);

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

/// Those that the gate needs. Valgrind is for a test that is started by hand, and
/// `xcrun` is there on macOS alone. Both fail by name where they are asked for.
#[cfg(all(test, unix))]
#[test]
fn host_peers_are_installed() {
    #[cfg(target_os = "linux")]
    require_process_descriptors();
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

/// Keep a FIFO open and empty until its reader's deadline passes. Opening
/// for writing without blocking succeeds only once the reader has arrived.
#[cfg(unix)]
pub fn expire_fifo<T>(
    path: &std::path::Path,
    duration: std::time::Duration,
    work: impl FnOnce(&std::sync::Arc<HandClock>) -> T,
) -> T {
    use rustix::fs::{Mode, OFlags, open};
    let clock = HandClock::new();
    std::thread::scope(|scope| {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let time = std::sync::Arc::clone(&clock);
        let timer = scope.spawn(move || {
            let writer =
                straumr_test_wait::look_until(straumr_test_wait::until(patience()), || {
                    open(
                        path,
                        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .ok()
                });
            time.advance(duration);
            let _writer = writer.expect("the reader never opened the FIFO");
            assert!(
                // real-time: Guard a stalled FIFO reader independently of its manual clock.
                wait.recv_timeout(patience()).is_ok(),
                "the empty read did not expire"
            );
        });
        let answer = work(&clock);
        release.send(()).unwrap();
        timer.join().unwrap();
        answer
    })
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
