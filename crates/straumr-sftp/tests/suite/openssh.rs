//! The real `ssh` and `sshd`, in a world of their own.
//!
//! `ssh` starts `sshd -i` as its proxy command, so nothing listens on a port
//! and no other host is involved. On macOS the proxy command connects to an
//! `sshd -i` on a loopback port of the test instead. All keys and known hosts
//! are made for the test in a temporary directory.

use crate::common;
use straumr_test_support::process_events;

use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use common::{Scratch, pattern, quick};
use straumr_sftp::model::SftpEnd;
use straumr_sftp::telemetry::Event;
use straumr_sftp::{
    Auth, Error, HostKeyPolicy, RequiredBy, SessionOptions, Setting, SettingFault as Fault, Sftp,
    SshConfig, SshConfigFile,
};

const HOST: &str = "Sftp.Test.Invalid";

/// The interop peer comes from test support. Independently exercise the
/// default SSH selection, which prefers the system installation.
#[test]
fn default_and_fixture_ssh_programs_accept_the_test_host() {
    let fixture = straumr_test_support::HostTool::Ssh.path();
    let command = SshConfig::new(HOST)
        .unwrap()
        .command(quick().connect_timeout)
        .unwrap()
        .into_command();
    let selected = std::path::Path::new(command.get_program());
    let usual = std::path::Path::new("/usr/bin/ssh");
    if straumr_test_support::executable(usual).is_ok() {
        assert_eq!(selected, usual);
    }
    let mut programs = vec![selected];
    if selected != fixture {
        programs.push(&fixture);
    }
    for program in programs {
        let version = Command::new(program).arg("-V").output().unwrap();
        assert!(version.status.success());
        eprintln!(
            "SSH peer {program:?} {}",
            String::from_utf8_lossy(&version.stderr)
                .trim()
                .escape_default()
        );
        straumr_test_support::child::checked(
            Command::new(program).args(["-G", "-F", "/dev/null", HOST]),
            64 * 1024,
        );
    }
}

#[test]
fn accepted_users_work_with_the_installed_ssh() {
    let ssh = straumr_test_support::HostTool::Ssh.path();
    // NUL cannot be passed through argv.
    for byte in 1..=127u8 {
        let c = char::from(byte);
        for user in [format!("{c}ab"), format!("a{c}b"), format!("ab{c}")] {
            let config = SshConfig::new(HOST).unwrap().program(&ssh).user(&user);
            match config.and_then(|config| config.validate()) {
                Err(Error::InvalidConfig(error)) if error.setting() == Setting::User => continue,
                Err(error) => panic!("{error}"),
                Ok(_) if c == '\\' => continue,
                Ok(_) => {}
            }
            let result = Command::new(&ssh)
                .args(["-G", "-F", "/dev/null", "-l", &user, HOST])
                .output()
                .unwrap();
            assert!(result.status.success(), "{user:?}: {:?}", result.stderr);
        }
    }
}

fn count(wanted: Event) -> usize {
    process_events::snapshot()
        .iter()
        .filter(|event| **event == wanted)
        .count()
}

/// Whether `sshd` needs a peer with an IP address. Once the user has logged in,
/// Apple's sets up an audit session with that address and ends the connection if
/// the system refuses it, as it does the "UNKNOWN" of a pipe.
const NEEDS_ADDRESS: bool = cfg!(target_os = "macos");

/// `sshd -i` for each connection to a loopback port, until dropped.
struct Loopback {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

/// Ended with their connections, however the thread that has them ends. A
/// process that `sshd` made can still hold a connection, and `nc` waits for its
/// end once an `ssh` that was killed cannot stop it.
struct Servers(Vec<(Child, TcpStream)>);

fn cleanup(result: std::io::Result<()>) {
    if let Err(error) = result {
        if !thread::panicking() {
            panic!("sshd cleanup: {error}");
        }
        use std::io::Write;
        let _result = writeln!(std::io::stderr(), "sshd cleanup: {error}");
    }
}

impl Servers {
    fn reap(&mut self, stop: bool) -> std::io::Result<()> {
        let mut failures = Vec::new();
        for index in (0..self.0.len()).rev() {
            let done = match self.0[index].0.try_wait() {
                Ok(status) => status.is_some(),
                Err(error) => {
                    failures.push(format!("status: {error}"));
                    false
                }
            };
            if !done && !stop {
                continue;
            }
            let (mut server, socket) = self.0.swap_remove(index);
            if let Err(error) = socket.shutdown(Shutdown::Both)
                && error.kind() != ErrorKind::NotConnected
            {
                failures.push(format!("shutdown: {error}"));
            }
            if !done {
                if let Err(error) = server.kill() {
                    failures.push(format!("kill: {error}"));
                }
                if let Err(error) = server.wait() {
                    failures.push(format!("wait: {error}"));
                }
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(std::io::Error::other(failures.join(", ")))
        }
    }
}

impl Drop for Servers {
    fn drop(&mut self) {
        cleanup(self.reap(true));
    }
}

impl Loopback {
    fn start(sshd: impl Fn() -> Command + Send + 'static) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        // joined: as this is dropped.
        let accept = thread::spawn(move || {
            let mut servers = Servers(Vec::new());
            while !stopped.load(Ordering::SeqCst) {
                servers.reap(false).unwrap();
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        // real-time: the pause between two looks at the queue.
                        thread::park_timeout(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                // Some systems hand the listener's mode on.
                stream.set_nonblocking(false).unwrap();
                let input = OwnedFd::from(stream.try_clone().unwrap());
                let output = input.try_clone().unwrap();
                let server = sshd()
                    .stdin(input)
                    .stdout(output)
                    .stderr(Stdio::null())
                    .spawn();
                servers.0.push((server.unwrap(), stream));
            }
        });
        Self {
            address,
            stop,
            accept: Some(accept),
        }
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            accept.thread().unpark();
            match straumr_test_support::end_of(accept, straumr_test_support::patience()) {
                Ok(Ok(())) => (),
                Ok(Err(payload)) if !thread::panicking() => std::panic::resume_unwind(payload),
                Ok(Err(payload)) => {
                    let why = payload
                        .downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| payload.downcast_ref::<&str>().copied())
                        .unwrap_or("non-string panic");
                    cleanup(Err(std::io::Error::other(format!("accept thread: {why}"))));
                    straumr_base::panics::discard(payload);
                }
                Err(_) => cleanup(Err(ErrorKind::TimedOut.into())),
            }
        }
    }
}

struct World {
    /// Before the directory its servers use.
    loopback: Option<Loopback>,
    dir: Scratch,
    user: String,
}

fn log_tail(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    const LIMIT: u64 = 4096;
    let mut file = fs::File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    file.seek(SeekFrom::Start(
        file.metadata()?.len().saturating_sub(LIMIT),
    ))?;
    let mut bytes = Vec::new();
    file.take(LIMIT).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).escape_default().to_string())
}

#[test]
fn sshd_diagnostics_are_bounded_and_escaped() {
    let scratch = Scratch::new();
    let log = scratch.path("log");
    assert_eq!(log_tail(&log).unwrap_err().kind(), ErrorKind::NotFound);
    fs::write(&log, format!("omitted{}\n\x1b", "a".repeat(4096))).unwrap();
    let tail = log_tail(&log).unwrap();
    assert!(!tail.contains("omitted"));
    assert!(!tail.chars().any(char::is_control));
    assert!(tail.ends_with(r"\n\u{1b}"));
    assert!(std::panic::catch_unwind(|| cleanup(Err(ErrorKind::BrokenPipe.into()))).is_err());
}

impl Drop for World {
    /// A client is told little about why the server ended a connection.
    fn drop(&mut self) {
        if thread::panicking() {
            use std::io::Write;
            let log = log_tail(&self.dir.path("sshd_log"))
                .unwrap_or_else(|error| format!("cannot read log: {error}"));
            let _result = writeln!(std::io::stderr(), "sshd log tail: {log}");
        }
    }
}

fn path_text(path: &std::path::Path) -> &str {
    let text = path.to_str().expect("OpenSSH fixtures require UTF-8 paths");
    assert!(
        !text.chars().any(char::is_control),
        "control in OpenSSH fixture path"
    );
    text
}

/// A word in a shell script. OpenSSH configuration uses different quoting.
fn word(path: &std::path::Path) -> String {
    format!("'{}'", path_text(path).replace('\'', "'\\''"))
}

fn directive(path: &std::path::Path) -> String {
    let path = path_text(path).replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{path}\"")
}

#[test]
fn shell_and_config_quote_paths_separately() {
    let path = std::path::Path::new("a b'c\"d");
    assert_eq!(word(path), "'a b'\\''c\"d'");
    assert_eq!(directive(path), "\"a b'c\\\"d\"");
}

impl World {
    fn new() -> Self {
        let dir = Scratch::new();
        let user = straumr_test_support::child::checked(
            straumr_test_support::HostTool::Id.command().arg("-un"),
            4096,
        );
        let user = String::from_utf8(user).unwrap().trim().to_owned();
        assert!(!user.is_empty() && !user.chars().any(char::is_control));
        let mut world = Self {
            loopback: None,
            dir,
            user,
        };
        world.keygen("host", "");
        world.keygen("key", "");
        world.keygen("locked", "pass phrase's \"$x\" %h");
        world.keygen("stranger", "");
        let public =
            |name: &str| fs::read_to_string(world.dir.path(&format!("{name}.pub"))).unwrap();
        fs::write(
            world.dir.path("authorized"),
            public("key") + &public("locked"),
        )
        .unwrap();
        fs::write(
            world.dir.path("known"),
            format!("sftp.test.invalid {}", public("host")),
        )
        .unwrap();
        fs::write(
            world.dir.path("wrong"),
            format!("sftp.test.invalid {}", public("stranger")),
        )
        .unwrap();
        fs::write(world.dir.path("empty"), "").unwrap();
        world.serve("");
        if NEEDS_ADDRESS {
            let (config, log) = (world.dir.path("sshd_config"), world.dir.path("sshd_log"));
            world.loopback = Some(Loopback::start(move || {
                let mut sshd = straumr_test_support::HostTool::Sshd.command();
                sshd.arg("-i").arg("-f").arg(&config).arg("-E").arg(&log);
                sshd
            }));
        }
        world
    }

    /// Configure `sshd` for the connections from now on.
    fn serve(&self, more: &str) {
        let config = format!(
            "HostKey {}\nAuthorizedKeysFile {}\nStrictModes no\nUsePAM no\nPidFile none\n\
             KbdInteractiveAuthentication no\nSubsystem sftp internal-sftp\n{more}",
            directive(&self.dir.path("host")),
            directive(&self.dir.path("authorized")).replace('%', "%%"),
        );
        fs::write(self.dir.path("sshd_config"), config).unwrap();
    }

    fn keygen(&self, name: &str, passphrase: &str) {
        let status = straumr_test_support::HostTool::SshKeygen
            .command()
            .args(["-q", "-t", "ed25519", "-C", "test", "-N", passphrase, "-f"])
            .arg(self.dir.path(name))
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// A new one each time: the last of the same name can still be running.
    fn script(&self, name: &str, body: &str) -> PathBuf {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let path = self.dir.path(&format!("{name}-{count}"));
        common::script(&path, &format!("#!/bin/sh\n{body}\n"));
        path
    }

    fn proxy(&self) -> String {
        self.proxy_script().replace('%', "%%")
    }

    fn proxy_script(&self) -> String {
        let program = |tool: straumr_test_support::HostTool| word(&tool.path());
        if let Some(Loopback { address, .. }) = &self.loopback {
            return format!(
                "{} {} {}",
                program(straumr_test_support::HostTool::Nc),
                address.ip(),
                address.port()
            );
        }
        format!(
            "{} -i -f {} -E {}",
            program(straumr_test_support::HostTool::Sshd),
            word(&self.dir.path("sshd_config")),
            word(&self.dir.path("sshd_log")),
        )
    }

    fn config(&self, auth: Auth) -> SshConfig {
        SshConfig::new(HOST)
            .unwrap()
            .program(straumr_test_support::HostTool::Ssh.path())
            .user(&self.user)
            .unwrap()
            .known_hosts(self.dir.path("known"))
            .auth(auth)
            .option("ProxyCommand", self.proxy())
            .unwrap()
    }

    fn key(&self, name: &str, passphrase: Option<&str>) -> Auth {
        Auth::Key {
            path: self.dir.path(name),
            passphrase: passphrase.map(|v| straumr_sftp::Secret::passphrase(v).unwrap().into()),
        }
    }
}

fn connect(config: &SshConfig) -> straumr_sftp::Result<Sftp> {
    Sftp::connect_with(
        config,
        SessionOptions {
            connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_secs(10))?,
            ..quick()
        },
    )
}

fn refused(error: &Error) -> (Setting, Fault) {
    match error {
        Error::InvalidConfig(invalid) => (invalid.setting(), invalid.fault()),
        error => panic!("{error}"),
    }
}

#[test]
fn an_additional_identity_can_authenticate_after_the_named_key_fails() {
    let world = World::new();
    let config = world
        .config(world.key("stranger", None))
        .option("IdentityFile", directive(&world.dir.path("key")))
        .unwrap();
    connect(&config).unwrap().close().unwrap();
}

#[test]
fn a_key_opens_a_working_session() {
    let world = World::new();
    let mut sftp = connect(&world.config(world.key("key", None))).unwrap();
    let content = pattern(5_000_000);
    sftp.upload_atomic(
        world.dir.remote("f"),
        content.as_slice(),
        &Default::default(),
    )
    .unwrap();
    assert!(
        sftp.read(
            world.dir.remote("f"),
            straumr_sftp::ByteCount::new(u64::MAX)
        )
        .unwrap()
            == content
    );
    sftp.close().unwrap();
}

#[test]
fn an_encrypted_key_needs_its_passphrase() {
    let world = World::new();
    let passphrase = "pass phrase's \"$x\" %h";
    connect(&world.config(world.key("locked", Some(passphrase)))).unwrap();
    for wrong in [None, Some("wrong")] {
        let error = connect(&world.config(world.key("locked", wrong))).unwrap_err();
        assert!(matches!(error, Error::Authentication(_)), "{error}");
    }
}

#[test]
fn validated_reconnect_and_askpass_line_boundary() {
    let world = World::new();
    let passphrase = "x".repeat(1023);
    world.keygen("long", &passphrase);
    fs::copy(world.dir.path("long.pub"), world.dir.path("authorized")).unwrap();
    let config = world.config(world.key("long", Some(&passphrase)));
    let validated = config.validate().unwrap();
    for _ in 0..2 {
        Sftp::connect_validated(&validated, quick())
            .unwrap()
            .close()
            .unwrap();
    }
    let too_long = format!("{passphrase}x");
    let error = straumr_sftp::Secret::passphrase(too_long).unwrap_err();
    let too_long = (
        Setting::Passphrase,
        Fault::TooLong {
            max: straumr_sftp::ByteCount::new(1023),
        },
    );
    assert_eq!(refused(&error), too_long);
}

#[test]
fn paths_with_every_special_character_are_taken_literally() {
    let world = World::new();
    let odd = world.dir.path("odd %h \"q\" #\\ ~ it's");
    fs::create_dir(&odd).unwrap();
    for name in ["locked", "known"] {
        fs::copy(world.dir.path(name), odd.join(name)).unwrap();
    }
    let auth = Auth::Key {
        path: odd.join("locked"),
        passphrase: Some(
            straumr_sftp::Secret::passphrase("pass phrase's \"$x\" %h")
                .unwrap()
                .into(),
        ),
    };
    let config = world.config(auth).known_hosts(odd.join("known"));
    connect(&config).unwrap();
}

straumr_test_support::isolated_test!(
    unknown_and_changed_host_keys_are_refused,
    run_unknown_and_changed_host_keys_are_refused
);

fn run_unknown_and_changed_host_keys_are_refused() {
    let _capture = process_events::listen();
    let ended = |error: &Error, reason| {
        let session = error.session().unwrap();
        assert_ne!(session.get(), 0);
        assert_eq!(count(Event::SftpEnded { session, reason }), 1);
    };
    let world = World::new();
    for (known, text) in [
        ("empty", "No ED25519 host key is known"),
        ("wrong", "HAS CHANGED"),
    ] {
        for policy in [HostKeyPolicy::Strict, HostKeyPolicy::AcceptNew] {
            if (known, policy) == ("empty", HostKeyPolicy::AcceptNew) {
                continue;
            }
            let config = world
                .config(world.key("key", None))
                .known_hosts(world.dir.path(known))
                .host_key_policy(policy);
            let error = connect(&config).unwrap_err();
            ended(&error, SftpEnd::HostKey);
            match error {
                Error::HostKey(failure) => {
                    assert!(
                        failure.message().to_string_lossy().contains(text),
                        "{failure}"
                    );
                    let marked = failure.message().to_string_lossy().contains("():");
                    assert!(!marked, "{failure}");
                    assert!(
                        failure.exit_code().map(straumr_sftp::model::ExitCode::get) == Some(255)
                    );
                }
                error => panic!("{known}: {error}"),
            }
        }
    }
    let stranger = world.config(world.key("stranger", None));
    let error = connect(&stranger).unwrap_err();
    assert!(matches!(error, Error::Authentication(_)), "{error}");
    ended(&error, SftpEnd::Authentication);
    // Nothing was written by the refusals.
    assert_eq!(fs::read(world.dir.path("empty")).unwrap(), b"");

    let config = world
        .config(world.key("key", None))
        .known_hosts(world.dir.path("new"))
        .host_key_policy(HostKeyPolicy::AcceptNew);
    let accepted = |session| count(Event::SftpHostKeyAccepted { session });
    let first = connect(&config).unwrap();
    // Standard error is read beside the session.
    straumr_test_support::eventually("the report of the new key", || {
        accepted(first.session()) != 0
    });
    let mut sessions = vec![first.session()];
    first.close().unwrap();
    for policy in [HostKeyPolicy::AcceptNew, HostKeyPolicy::Strict] {
        let again = connect(&config.clone().host_key_policy(policy)).unwrap();
        sessions.push(again.session());
        again.close().unwrap();
    }
    assert_eq!(
        sessions.into_iter().map(accepted).collect::<Vec<_>>(),
        [1, 0, 0]
    );
}

// `ssh` warns if it chose the algorithms itself, and since 10.1.
straumr_test_support::isolated_test!(
    a_key_exchange_that_ssh_warns_of_is_told,
    run_a_key_exchange_that_ssh_warns_of_is_told
);

fn run_a_key_exchange_that_ssh_warns_of_is_told() {
    let _capture = process_events::listen();
    let world = World::new();
    world.serve("KexAlgorithms curve25519-sha256\n");
    let settings = straumr_test_support::HostTool::Ssh
        .command()
        .args(["-G", "-F", "none", HOST])
        .output()
        .unwrap();
    assert!(settings.status.success(), "{settings:?}");
    let warns = String::from_utf8_lossy(&settings.stdout).contains("warnweakcrypto");
    let warned = |session| count(Event::SftpKeyExchangeWarned { session });

    // A login that is refused has heard all that `ssh` said.
    let stranger = world.config(world.key("stranger", None));
    let mut cases = vec![
        (stranger.clone(), usize::from(warns)),
        (
            stranger
                .clone()
                .option("KexAlgorithms", "curve25519-sha256")
                .unwrap(),
            0,
        ),
    ];
    if warns {
        cases.push((stranger.option("WarnWeakCrypto", "no").unwrap(), 0));
    }
    for (config, expected) in cases {
        let error = connect(&config).unwrap_err();
        assert_eq!(warned(error.session().unwrap()), expected);
        let Error::Authentication(failure) = &error else {
            panic!("{error}");
        };
        let said = failure.message().to_string_lossy();
        assert!(!said.contains("quantum") && !said.contains("():"), "{said}");
    }
    if warns {
        let sftp = connect(&world.config(world.key("key", None))).unwrap();
        let session = sftp.session();
        straumr_test_support::eventually("the warning", || warned(session) != 0);
        assert_eq!(warned(session), 1);
    }
}

/// The rules of `ssh`, which the documentation of `SshConfig::known_hosts` tells.
#[test]
fn a_port_without_a_host_key_goes_by_the_bare_host() {
    let world = World::new();
    let public = |name: &str| fs::read_to_string(world.dir.path(&format!("{name}.pub"))).unwrap();
    let (own, other) = (public("host"), public("stranger"));
    let (bare, port) = ("sftp.test.invalid", "[sftp.test.invalid]:2222");
    let known = world.dir.path("known");
    let attempt = |entries: &str, policy, alias: Option<&str>| {
        fs::write(&known, entries).unwrap();
        let mut config = world
            .config(world.key("key", None))
            .port(straumr_sftp::Port::new(2222).unwrap())
            .host_key_policy(policy);
        if let Some(alias) = alias {
            config = config.option("HostKeyAlias", alias).unwrap();
        }
        match connect(&config) {
            Ok(_) => true,
            Err(Error::HostKey(_)) => false,
            Err(error) => panic!("{error}"),
        }
    };
    for policy in [HostKeyPolicy::Strict, HostKeyPolicy::AcceptNew] {
        let new = policy == HostKeyPolicy::AcceptNew;
        for (entries, accepted, recorded) in [
            (format!("{bare} {own}"), true, false),
            (format!("{port} {own}"), true, false),
            (format!("{bare} {other}{port} {own}"), true, false),
            // One for the port that differs decides.
            (format!("{bare} {own}{port} {other}"), false, false),
            // One for the bare host that differs does not.
            (format!("{bare} {other}"), new, new),
            (format!("@revoked {port} {own}{bare} {own}"), false, false),
        ] {
            assert_eq!(attempt(&entries, policy, None), accepted, "{entries}");
            let changed = fs::read_to_string(&known).unwrap() != entries;
            assert_eq!(changed, recorded, "{entries}");
        }
        // With a name of its own the port is on its own.
        let apart = |entries: String| attempt(&entries, policy, Some(port));
        assert_eq!(apart(format!("{bare} {own}")), new);
        assert!(apart(format!("{port} {own}")));
        assert!(!apart(format!("{bare} {own}{port} {other}")));

        if ssh_version() >= (10, 7) {
            let revoked = format!("@revoked {bare} {own}");
            assert!(!attempt(&revoked, policy, None));
            assert!(!attempt(&format!("{revoked}{port} {own}"), policy, None));
        }
    }
}

fn ssh_version() -> (u32, u32) {
    let output = straumr_test_support::HostTool::Ssh
        .command()
        .arg("-V")
        .output();
    let text = String::from_utf8(output.unwrap().stderr).unwrap();
    let version = text.split_once("OpenSSH_").and_then(|(_, rest)| {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (major, minor) = rest[..end].split_once('.')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    });
    version.unwrap_or_else(|| panic!("{text}"))
}

/// A certificate has the name of the host and no port.
#[test]
fn a_host_certificate_counts_on_every_port() {
    let world = World::new();
    world.keygen("ca", "");
    let authority = fs::read_to_string(world.dir.path("ca.pub")).unwrap();
    // Nothing but the authority is known, and nothing but a certificate is taken.
    fs::write(
        world.dir.path("known"),
        format!("@cert-authority sftp.test.invalid {authority}"),
    )
    .unwrap();
    world.serve(&format!(
        "HostCertificate {}\n",
        directive(&world.dir.path("host-cert.pub"))
    ));
    for (principal, accepted) in [("sftp.test.invalid", true), ("other.invalid", false)] {
        let signed = straumr_test_support::HostTool::SshKeygen
            .command()
            .args(["-q", "-h", "-I", "test", "-n", principal, "-s"])
            .arg(world.dir.path("ca"))
            .arg(world.dir.path("host.pub"))
            .status()
            .unwrap();
        assert!(signed.success());
        for port in [22, 2222] {
            let config = world
                .config(world.key("key", None))
                .port(straumr_sftp::Port::new(port).unwrap())
                .option("HostKeyAlgorithms", "ssh-ed25519-cert-*")
                .unwrap();
            match connect(&config) {
                Ok(_) => assert!(accepted),
                // On another port 10.6 goes on to stumble over its own retry with the plain
                // key, and ends without the words of a refused host key.
                Err(Error::HostKey(failure) | Error::Connect(failure)) => {
                    let said = failure.message().to_string_lossy();
                    assert!(
                        !accepted && said.contains("not a listed principal"),
                        "{said}"
                    );
                }
                Err(error) => panic!("{error}"),
            }
        }
    }
}

#[test]
fn refused_credentials_are_an_authentication_error() {
    let world = World::new();
    for auth in [
        world.key("stranger", None),
        // This sshd has no right to check passwords, so it refuses them all.
        Auth::Password(
            straumr_sftp::User::new(&world.user).unwrap(),
            straumr_sftp::Secret::password("wrong").unwrap().into(),
        ),
    ] {
        let started = Instant::now();
        let error = connect(&world.config(auth)).unwrap_err();
        assert!(matches!(error, Error::Authentication(_)), "{error}");
        assert!(started.elapsed() < Duration::from_secs(8));
    }
}

/// As with an agent that has more keys than the server lets one try. New versions
/// count a key that is only asked about apart, so this gives a password.
#[test]
fn a_server_that_wants_no_more_attempts_refused_the_login() {
    let world = World::new();
    world.serve("MaxAuthTries 1\n");
    let error = connect(&world.config(Auth::Password(
        straumr_sftp::User::new(&world.user).unwrap(),
        straumr_sftp::Secret::password("wrong").unwrap().into(),
    )))
    .unwrap_err();
    assert!(matches!(error, Error::Authentication(_)), "{error}");
    assert!(error.to_string().contains("Too many"), "{error}");
}

const POSES: [&str; 2] = [
    "Host key verification failed.",
    "u@h: Permission denied (publickey).",
];

/// Standard error of `ssh` is also that of its proxy, such as the `ssh` for a jump
/// host.
#[test]
fn a_proxy_cannot_be_mistaken_for_ssh() {
    let world = World::new();
    for pose in POSES {
        let config = |then: &str| {
            // `ssh` puts an `exec` before the command, so a list needs a file.
            let proxy = world.script("proxy", &format!("echo '{pose}' >&2\n{then}"));
            let proxy = word(&proxy).replace('%', "%%");
            SshConfig::new(HOST)
                .unwrap()
                .program(straumr_test_support::HostTool::Ssh.path())
                .user(&world.user)
                .unwrap()
                .known_hosts(world.dir.path("known"))
                .auth(world.key("stranger", None))
                .option("ProxyCommand", proxy)
                .unwrap()
        };
        for policy in [HostKeyPolicy::Strict, HostKeyPolicy::AcceptNew] {
            let error = connect(&config("exit 1").host_key_policy(policy)).unwrap_err();
            let Error::Connect(failure) = &error else {
                panic!("{error}");
            };
            assert!(
                failure.message().to_string_lossy().contains(pose),
                "{error}"
            );
        }
        // What `ssh` itself says is still found behind it.
        let config = config(&format!("exec {}", world.proxy_script()));
        let error = connect(&config).unwrap_err();
        assert!(matches!(error, Error::Authentication(_)), "{error}");
        let error = connect(&config.known_hosts(world.dir.path("wrong"))).unwrap_err();
        assert!(matches!(error, Error::HostKey(_)), "{error}");
    }
}

/// Once the login has succeeded, standard error is that of the remote command, which
/// can be an `ssh` too. `sshd` does not pass it on for a subsystem, others can.
#[test]
fn the_remote_command_cannot_be_mistaken_for_ssh() {
    let world = World::new();
    let mark = |function: &str| format!("sshconnect2.c:{function}():1 (bin=ssh, pid='$$'): ");
    let refused = format!(
        "{}Host key verification failed.",
        mark("verify_host_key_callback")
    );
    let logged_in = format!("{}Authenticated to h.", mark("ssh_userauth2"));
    let fails = |lines: &[&str]| {
        let mut body: String = lines
            .iter()
            .map(|line| format!("echo '{line}' >&2\n"))
            .collect();
        body.push_str("exit 255");
        let config = world.config(Auth::Default);
        connect(&config.program(world.script("pose", &body))).unwrap_err()
    };
    let hint = "command-line: line 0: Bad configuration option: permitremoteopen";
    let Error::Connect(failure) = fails(&[hint]) else {
        panic!("unmarked diagnostic")
    };
    assert_eq!(
        failure.rejected_option(),
        Some(straumr_sftp::RejectedOption::PermitRemoteOpen)
    );
    assert_eq!(
        failure.login_marks(),
        Some(straumr_sftp::LoginMarks::Unseen)
    );
    let Error::Connect(failure) = fails(&[&logged_in, hint]) else {
        panic!("remote diagnostic")
    };
    assert_eq!(failure.rejected_option(), None);
    assert_eq!(failure.login_marks(), Some(straumr_sftp::LoginMarks::Seen));
    let error = fails(&[&refused]);
    assert!(matches!(error, Error::HostKey(_)), "{error}");
    for lines in [&[POSES[0]][..], &[&logged_in, &refused]] {
        let error = fails(lines);
        let Error::Connect(failure) = &error else {
            panic!("{error}");
        };
        assert_eq!(failure.message(), POSES[0]);
    }
}

/// Only the `ssh` that was started here is asked, so a script has to become it.
#[test]
fn a_script_that_becomes_ssh_is_recognised() {
    let world = World::new();
    let ssh = straumr_test_support::HostTool::Ssh.path();
    let ssh = word(&ssh);
    let config = world.config(world.key("stranger", None));
    let script = world.script("becomes", &format!("exec {ssh} \"$@\""));
    let error = connect(&config.clone().program(script)).unwrap_err();
    assert!(matches!(error, Error::Authentication(_)), "{error}");
    let script = world.script("runs", &format!("{ssh} \"$@\"\nexit $?"));
    let error = connect(&config.program(script)).unwrap_err();
    assert!(matches!(error, Error::Connect(_)), "{error}");
    assert!(error.to_string().contains("Permission denied"), "{error}");
}

/// The built-in askpass answers one exact question, so this pins the question
/// the installed `ssh` asks, and that nothing else is answered.
#[test]
fn the_password_is_given_for_the_question_ssh_asks() {
    let world = World::new();
    let key = fs::read_to_string(world.dir.path("host.pub")).unwrap();
    let known = format!("sftp.test.invalid,[sftp.test.invalid]:2222,::1 {key}");
    fs::write(world.dir.path("known"), known).unwrap();
    let asked = world.dir.path("asked");
    let body = format!("printf '%s' \"$1\" > {}; echo no", word(&asked));
    let recorder = world.script("ask", &body);
    let password = || {
        world.config(Auth::Password(
            straumr_sftp::User::new(&world.user).unwrap(),
            straumr_sftp::Secret::password("sesame").unwrap().into(),
        ))
    };
    let address = SshConfig::new("0:0::0:1")
        .unwrap()
        .program(straumr_test_support::HostTool::Ssh.path())
        .user(&world.user)
        .unwrap()
        .known_hosts(world.dir.path("known"))
        .auth(Auth::Password(
            straumr_sftp::User::new(&world.user).unwrap(),
            straumr_sftp::Secret::password("sesame").unwrap().into(),
        ))
        .option("ProxyCommand", world.proxy())
        .unwrap();
    for config in [
        password(),
        password().user("x".repeat(40)).unwrap(),
        password().port(straumr_sftp::Port::new(2222).unwrap()),
        password()
            .port(straumr_sftp::Port::new(2222).unwrap())
            .option("HostKeyAlias", "[Sftp.Test.Invalid]:2222")
            .unwrap(),
        password().option("HostName", "::1").unwrap(),
        address.clone(),
        address.port(straumr_sftp::Port::new(2222).unwrap()),
    ] {
        let error = connect(&config.clone().auth(Auth::Password(
            config.remote_user().unwrap().clone(),
            straumr_sftp::AnswerSource::Helper(recorder.clone()),
        )))
        .unwrap_err();
        assert!(matches!(error, Error::Authentication(_)), "{error}");
        let question = fs::read_to_string(&asked).unwrap();
        fs::remove_file(&asked).unwrap();

        // Run the askpass program as ssh would, in the environment of ssh.
        let command = config
            .command(straumr_sftp::SessionTimeout::new(Duration::from_secs(1)).unwrap())
            .unwrap();
        assert!(!format!("{command:?}").contains("sesame"));
        let with_option = config
            .clone()
            .option("ProxyCommand", "token-sentinel")
            .unwrap();
        assert!(!format!("{with_option:?}").contains("token-sentinel"));
        let command = command.into_command();
        let variables: Vec<_> = command
            .get_envs()
            .filter_map(|(name, value)| Some((name.to_owned(), value?.to_owned())))
            .collect();
        let get = |name: &str| variables.iter().find(|(n, _)| n == name).unwrap().1.clone();
        assert_eq!(get("SSH_ASKPASS_REQUIRE"), "force");
        let answer = |question: &str| {
            let output = Command::new(get("SSH_ASKPASS"))
                .env_clear()
                .envs(variables.clone())
                .arg(question)
                .output()
                .unwrap();
            String::from_utf8(output.stdout).unwrap()
        };
        assert_eq!(answer(&question), "sesame\n", "{question}");
        // No supported version cuts the name, so that would be the question of another.
        let (user, rest) = question.split_once('@').unwrap();
        if user == "x".repeat(40) {
            assert_eq!(answer(&format!("{}@{rest}", "x".repeat(30))), "");
        }
        assert_eq!(
            answer("Are you sure you want to continue connecting (yes/no)? "),
            ""
        );
        // The secret is nowhere on the command line.
        assert!(!format!("{:?}", command.get_args().collect::<Vec<_>>()).contains("sesame"));
    }
}

#[test]
fn a_hanging_connection_is_given_up_on_time() {
    let world = World::new();
    let config = world.config(world.key("key", None));
    let fake = world.script("hang", "exec sleep 30");
    // It ends when ssh does. What only sleeps would be left behind.
    let silent = world.script("silent", "while read -r line; do :; done");
    let silent = format!("'{}'", silent.to_str().unwrap().replace('\'', "'\\''"));
    // A hang of ssh itself, and one of the network below it.
    for config in [
        config.clone().program(fake),
        SshConfig::new(HOST)
            .unwrap()
            .program(straumr_test_support::HostTool::Ssh.path())
            .option("ProxyCommand", silent)
            .unwrap(),
    ] {
        let options = SessionOptions {
            connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(500)).unwrap(),
            ..quick()
        };
        let started = Instant::now();
        let error = Sftp::connect_with(&config, options).unwrap_err();
        assert!(matches!(error, Error::TimedOut { .. }), "{error}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}

#[test]
fn a_closed_connection_is_no_authentication_failure() {
    let config = SshConfig::new(HOST)
        .unwrap()
        .program(straumr_test_support::HostTool::Ssh.path())
        .option("ProxyCommand", "false")
        .unwrap();
    let error = connect(&config).unwrap_err();
    assert!(matches!(error, Error::Connect(_)), "{error}");
}

#[test]
fn the_caller_cannot_undo_the_fixed_options() {
    let world = World::new();
    let config = world
        .config(world.key("key", None))
        .known_hosts(world.dir.path("wrong"))
        .option("StrictHostKeyChecking", "no")
        .unwrap();
    assert!(matches!(connect(&config), Err(Error::InvalidConfig(_))));
    let config = world
        .config(world.key("key", None))
        .option("User", "straumr-nobody")
        .unwrap();
    assert!(matches!(connect(&config), Err(Error::InvalidConfig(_))));
}

#[test]
fn a_configuration_file_is_read_only_on_request() {
    let world = World::new();
    let file = world.dir.path("ssh_config");
    // `Quiet` would hide the reason of a failure, and a terminal would break
    // the protocol. Both are overruled.
    fs::write(
        &file,
        format!(
            "LogLevel QUIET\nRequestTTY force\nRemoteCommand id\nProxyCommand {}\n",
            world.proxy()
        ),
    )
    .unwrap();
    let config = SshConfig::new(HOST)
        .unwrap()
        .program(straumr_test_support::HostTool::Ssh.path())
        .user(&world.user)
        .unwrap()
        .known_hosts(world.dir.path("known"))
        .config_file(SshConfigFile::File(file));
    connect(&config.clone().auth(world.key("key", None))).unwrap();
    let error = connect(&config.clone().auth(world.key("stranger", None))).unwrap_err();
    assert!(matches!(error, Error::Authentication(_)), "{error}");
    // The configuration can run programs, which would see the secret.
    let error = connect(&config.auth(Auth::Password(
        straumr_sftp::User::new(&world.user).unwrap(),
        straumr_sftp::Secret::password("x").unwrap().into(),
    )))
    .unwrap_err();
    let askpass = Fault::Required(RequiredBy::ConfigFile);
    assert_eq!(refused(&error), (Setting::Askpass, askpass));
}

#[test]
fn unusable_settings_fail_before_anything_runs() {
    let world = World::new();
    let program = world.script("marker", &format!("touch {}", word(&world.dir.path("ran"))));
    let config = || world.config(world.key("key", None)).program(&program);
    let locked = |p: &str| world.key("locked", Some(p));
    let pipe = world.dir.path("pipe");
    assert!(
        straumr_test_support::HostTool::Mkfifo
            .command()
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let needs_askpass = |by| (Setting::Askpass, Fault::Required(by));
    // `config` has an option of its own in front.
    for (expected, config) in [
        (
            (Setting::Host, Fault::NotAHost),
            SshConfig::new("-oProxyCommand=x"),
        ),
        (
            (Setting::User, Fault::UnsafeText),
            config().user("-oProxyCommand=x"),
        ),
        (
            (Setting::Port, Fault::OutOfRange),
            straumr_sftp::Port::new(0).map(|port| config().port(port)),
        ),
        (
            (Setting::PrivateKey, Fault::Unreadable),
            Ok(config().auth(world.key("missing", None))),
        ),
        (
            (Setting::KnownHosts, Fault::Unreadable),
            Ok(config().known_hosts(world.dir.path("missing"))),
        ),
        (
            (Setting::KnownHosts, Fault::NotAFile),
            Ok(config().known_hosts(world.dir.path(""))),
        ),
        (
            (Setting::Passphrase, Fault::LineBreakOrNul),
            straumr_sftp::Secret::passphrase("a\nb").map(|_| config()),
        ),
        (
            needs_askpass(RequiredBy::EqualsSign(Setting::User)),
            Ok(config().auth(Auth::Password(
                straumr_sftp::User::new("a=b").unwrap(),
                straumr_sftp::Secret::password("x").unwrap().into(),
            ))),
        ),
        (
            (
                Setting::OptionName(straumr_sftp::model::OptionIndex::new(1)),
                Fault::NotAlphanumeric,
            ),
            config().option("-x", "y"),
        ),
        (
            (
                Setting::OptionValue(straumr_sftp::model::OptionIndex::new(1)),
                Fault::LineBreakOrNul,
            ),
            config().option("LogLevel", "x\ny"),
        ),
        (
            (Setting::KnownHosts, Fault::NotAFile),
            Ok(config().known_hosts(&pipe)),
        ),
        (
            needs_askpass(RequiredBy::LeakingOption(
                straumr_sftp::model::OptionIndex::new(1),
            )),
            Ok(config().auth(locked("x")).option("sendenv", "*").unwrap()),
        ),
    ] {
        let error = config.and_then(|cfg| connect(&cfg)).unwrap_err();
        assert_eq!(refused(&error), expected);
    }
    let plain = world.dir.path("key");
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o600)).unwrap();
    let error = config().program(plain).validate().unwrap_err();
    assert_eq!(refused(&error), (Setting::Program, Fault::NotExecutable));
    assert!(!world.dir.path("ran").exists());
}

#[test]
fn text_after_the_server_has_spoken_is_not_about_the_login() {
    let world = World::new();
    // Says VERSION with the limits extension, then poses as ssh. The request for
    // the limits shows that the client has read VERSION, and the opening message
    // is taken first, or the client could find the process gone before either.
    let limits = straumr_sftp::proto::Extension::LIMITS;
    fs::write(world.dir.path("version"), common::version(&[limits])).unwrap();
    let body = format!(
        "{}\ntake 9 >/dev/null\ncat {}\ntake 1 >/dev/null\n\
         echo \"sshconnect2.c:verify_host_key_callback():1 (pid=$$): Host key\" >&2\nexit 255",
        common::TAKE,
        word(&world.dir.path("version")),
    );
    let config = world
        .config(Auth::Default)
        .program(world.script("pose", &body));
    match connect(&config).unwrap_err() {
        Error::Connect(failure) => assert_eq!(failure.message(), "Host key"),
        error => panic!("{error}"),
    }
}
