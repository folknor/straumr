//! The `ssh` command line, and what its failures mean.
//!
//! Values from the caller cross three parsers on their way: the argument list,
//! the option parser of `ssh`, and its `%` and `${}` expansion. Each value is
//! checked or quoted for all of them.

use std::ffi::OsString;
use std::fmt;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::error::{Error, Failure, PipeFailure, Result, sanitize};

pub(crate) fn pipe_stdio(command: &mut Command) {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
}

/// A password or a passphrase. Its `Debug` output hides the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wrap a secret.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// `ssh` reads one line of at most 1023 bytes and drops the rest without
    /// a word, so anything longer would be sent wrong.
    fn checked(&self) -> Result<&str> {
        if self.0.is_empty() {
            return Err(config("the password or passphrase is empty"));
        }
        if self.0.len() > 1023 || self.0.contains(['\r', '\n', '\0']) {
            return Err(config(
                "ssh cannot take a password or passphrase over 1023 bytes or with a line break",
            ));
        }
        Ok(&self.0)
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// How to log in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Auth {
    /// Whatever `ssh` finds without asking: the agent, the user's default
    /// keys, and what an [`SshConfigFile`] adds.
    #[default]
    Default,
    /// The `password` method, and only that. Needs a user name.
    Password(Secret),
    /// One private key file, and only that. The agent is not asked.
    Key {
        /// The private key file.
        path: PathBuf,
        /// The passphrase, if the key is encrypted.
        passphrase: Option<Secret>,
    },
}

/// What to do about a server whose key is not in the known hosts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Refuse it.
    #[default]
    Strict,
    /// Accept and record it. A key that differs from a recorded one is still
    /// refused. Without an explicit file, OpenSSH uses its configured user
    /// known-hosts file, normally `~/.ssh/known_hosts`.
    /// The first connection is open to an impostor.
    AcceptNew,
}

/// Which configuration files `ssh` reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SshConfigFile {
    /// None. `ssh` gets a small, fixed environment too.
    #[default]
    Isolated,
    /// The user's and the system's. These can redirect the connection, change
    /// the name a host key is looked up by, and run commands, so they are
    /// trusted like this program. `ssh` inherits the environment.
    User,
    /// This one, under the same terms as [`SshConfigFile::User`].
    File(PathBuf),
}

/// How to reach a server with the system's `ssh`.
///
/// `ssh` never asks the terminal for anything. Whatever it would ask for and
/// was not given here makes the connection fail.
///
/// Needs OpenSSH 8.5 or later, and 8.7 with an [`SshConfigFile`] other than
/// [`SshConfigFile::Isolated`].
#[derive(Clone)]
pub struct SshConfig {
    host: String,
    port: Option<u16>,
    user: Option<String>,
    auth: Auth,
    known_hosts: Option<PathBuf>,
    host_key_policy: HostKeyPolicy,
    config: SshConfigFile,
    program: Option<PathBuf>,
    askpass: Option<PathBuf>,
    options: Vec<(String, String)>,
}

impl fmt::Debug for SshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConfig").finish_non_exhaustive()
    }
}

/// A prepared OpenSSH command with redacted debug output.
pub struct SshCommand(Command);

impl fmt::Debug for SshCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshCommand").finish_non_exhaustive()
    }
}

impl SshCommand {
    /// Extract the command for spawning. Its environment can contain credentials.
    pub fn into_command(self) -> Command {
        self.0
    }
}

impl SshConfig {
    /// Connect to `host`: a DNS name, an address, or an alias from the
    /// configuration file.
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: None,
            user: None,
            auth: Auth::Default,
            known_hosts: None,
            host_key_policy: HostKeyPolicy::Strict,
            config: SshConfigFile::Isolated,
            program: None,
            askpass: None,
            options: Vec::new(),
        }
    }

    /// The port, instead of 22 or the configured one.
    pub fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// The remote user name.
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    /// How to log in.
    pub fn auth(mut self, auth: Auth) -> Self {
        self.auth = auth;
        self
    }

    /// Trust only the keys in this file, instead of the user's and the
    /// system's known hosts.
    ///
    /// A port other than 22 set with [`SshConfig::port`] needs an entry for
    /// `[host]:port`. One for the bare host will not do, as it would for `ssh`
    /// on its own and does with an [`SshConfigFile`].
    pub fn known_hosts(mut self, path: impl Into<PathBuf>) -> Self {
        self.known_hosts = Some(path.into());
        self
    }

    /// What to do about unknown servers.
    pub fn host_key_policy(mut self, policy: HostKeyPolicy) -> Self {
        self.host_key_policy = policy;
        self
    }

    /// Which configuration files to read.
    pub fn config_file(mut self, config: SshConfigFile) -> Self {
        self.config = config;
        self
    }

    /// The `ssh` program to run. By default `/usr/bin/ssh` if it exists, or
    /// else the first in `PATH`.
    ///
    /// With a shell script here, a password or passphrase needs
    /// [`SshConfig::askpass`]: shells do not pass on the variable that carries
    /// it.
    pub fn program(mut self, path: impl Into<PathBuf>) -> Self {
        self.program = Some(path.into());
        self
    }

    /// A program that answers the password or passphrase prompt, instead of
    /// the built-in way.
    ///
    /// `ssh` runs it with the prompt as its only argument and reads one line
    /// from its standard output. How it gets the secret is up to the caller:
    /// with this set, the secret in [`Auth`] is not passed on.
    ///
    /// The built-in way is `printenv`: `ssh` gets the secret in an environment
    /// variable named exactly like the expected prompt, so no other question
    /// is answered. It writes nothing to disk, but the secret stays in the
    /// environment of `ssh` while the connection lasts, where the same user
    /// and root can read it. It is not available on Windows or together with a
    /// configuration file.
    pub fn askpass(mut self, path: impl Into<PathBuf>) -> Self {
        self.askpass = Some(path.into());
        self
    }

    /// Add `-o name=value`.
    ///
    /// This cannot replace an option this type sets, since `ssh` keeps the
    /// first value it sees. It can add to one that takes several, such as
    /// `IdentityFile`. Options can run commands, which see the secret of the
    /// built-in askpass, so they must not come from an untrusted source.
    /// `SendEnv`, which could send that secret to the server, and `Include` are
    /// refused together with it. A `ProxyCommand` that does not end when its
    /// input does can outlive a killed `ssh`.
    pub fn option(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.options.push((name.into(), value.into()));
        self
    }

    /// Check the settings and build the command. Its standard streams are
    /// pipes.
    pub fn command(&self, connect_timeout: Duration) -> Result<SshCommand> {
        crate::limits::validate_timeout(connect_timeout)?;
        check_host(&self.host)?;
        let isolated = self.config == SshConfigFile::Isolated;
        let mut command = Command::new(self.ssh_program());
        pipe_stdio(&mut command);
        if isolated {
            self.isolate_environment(&mut command);
        }

        match &self.config {
            SshConfigFile::Isolated => {
                command.args(["-F", "none"]);
            }
            SshConfigFile::User => {}
            SshConfigFile::File(path) => {
                command
                    .arg("-F")
                    .arg(readable(path, "the configuration file")?);
            }
        }
        // Options in front win, so these hold against everything after them.
        let mut set = |name: &str, value: &str| {
            command.arg("-o").arg(format!("{name}={value}"));
        };
        // OpenSSH accepts whole seconds. The driver enforces the precise deadline.
        let seconds = (connect_timeout.as_secs() + u64::from(connect_timeout.subsec_nanos() != 0))
            .to_string();
        set("ConnectTimeout", &seconds);
        // At this level the server's banner is not shown, so it cannot pose
        // as a message from ssh.
        set("LogLevel", "ERROR");
        set("RequestTTY", "no");
        set("ClearAllForwardings", "yes");
        set("ForwardAgent", "no");
        set("ForwardX11", "no");
        set("ControlMaster", "no");
        set("ControlPath", "none");
        set("PermitLocalCommand", "no");
        set("UpdateHostKeys", "no");
        set("VerifyHostKeyDNS", "no");
        set(
            "StrictHostKeyChecking",
            match self.host_key_policy {
                HostKeyPolicy::Strict => "yes",
                HostKeyPolicy::AcceptNew => "accept-new",
            },
        );
        if !isolated {
            set("RemoteCommand", "none");
            set("StdinNull", "no");
            set("ForkAfterAuthentication", "no");
        }
        // For another port, ssh looks up `[host]:port` and then accepts a key
        // recorded for the bare host. Under an alias it looks up only that.
        let mut name = self.host.to_ascii_lowercase();
        if let Some(port) = self.port.filter(|&port| isolated && port != 22) {
            name = format!("[{name}]:{port}");
            set("HostKeyAlias", &name);
        }
        if let Some(path) = &self.known_hosts {
            let path = match self.host_key_policy {
                HostKeyPolicy::Strict => readable(path, "the known hosts file")?,
                HostKeyPolicy::AcceptNew => absolute(path)?,
            };
            set("UserKnownHostsFile", &quote(&path)?);
            set("GlobalKnownHostsFile", null_device());
            set("KnownHostsCommand", "none");
        }

        let mut prompts = Vec::new();
        let secret = match &self.auth {
            Auth::Default => None,
            Auth::Password(secret) => {
                set("PreferredAuthentications", "password");
                set("NumberOfPasswordPrompts", "1");
                let Some(user) = &self.user else {
                    return Err(config("a password needs a user name"));
                };
                prompts = password_prompts(user, &name);
                Some(secret)
            }
            Auth::Key { path, passphrase } => {
                let path = readable(path, "the private key")?;
                set("PreferredAuthentications", "publickey");
                set("IdentitiesOnly", "yes");
                set("IdentityAgent", "none");
                set("NumberOfPasswordPrompts", "1");
                set("IdentityFile", &quote(&path)?);
                if passphrase.is_some() {
                    prompts = passphrase_prompts(&path)?;
                }
                passphrase.as_ref()
            }
        };
        set("BatchMode", if secret.is_some() { "no" } else { "yes" });
        for (name, value) in &self.options {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(config(format!("{name:?} is not the name of an option")));
            }
            if value.contains(['\r', '\n', '\0']) {
                return Err(config(format!("the value of {name} holds a line break")));
            }
            set(name, value);
        }

        if let Some(port) = self.port {
            if port == 0 {
                return Err(config("port 0 cannot be connected to"));
            }
            command.arg("-p").arg(port.to_string());
        }
        if let Some(user) = &self.user {
            check_user(user)?;
            command.arg("-l").arg(user);
        }
        command.args(["-s", "--", &self.host, "sftp"]);
        self.set_askpass(&mut command, secret, &prompts, isolated)?;
        Ok(SshCommand(command))
    }

    fn ssh_program(&self) -> PathBuf {
        match &self.program {
            Some(path) => path.clone(),
            None => {
                let usual = PathBuf::from("/usr/bin/ssh");
                if usual.exists() {
                    usual
                } else {
                    PathBuf::from("ssh")
                }
            }
        }
    }

    /// Variables can make `ssh` load libraries or run programs, so it gets
    /// only those it needs.
    fn isolate_environment(&self, command: &mut Command) {
        const KEEP: &[&str] = &[
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SystemRoot",
            "SystemDrive",
            "windir",
            "USERNAME",
            "USERPROFILE",
            "ProgramData",
            "TEMP",
            "TMP",
        ];
        command.env_clear();
        let agent = (self.auth == Auth::Default).then_some("SSH_AUTH_SOCK");
        for name in KEEP.iter().copied().chain(agent) {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
    }

    /// With `force`, `ssh` takes every answer from the askpass program and
    /// never opens the terminal. Other `ssh` processes it starts, such as for
    /// a jump host, inherit that.
    fn set_askpass(
        &self,
        command: &mut Command,
        secret: Option<&Secret>,
        prompts: &[String],
        isolated: bool,
    ) -> Result<()> {
        command.env("SSH_ASKPASS_REQUIRE", "force");
        // A file that cannot be executed, which answers every question with
        // nothing.
        command.env("SSH_ASKPASS", null_device());
        let Some(secret) = secret else {
            return Ok(());
        };
        if let Some(program) = &self.askpass {
            command.env("SSH_ASKPASS", absolute(program)?);
            return Ok(());
        }
        let value = secret.checked()?;
        if !isolated {
            return Err(config(
                "with a configuration file, a password or passphrase needs an askpass program",
            ));
        }
        let printenv = ["/usr/bin/printenv", "/bin/printenv"]
            .into_iter()
            .find(|path| Path::new(path).exists())
            .ok_or_else(|| {
                config(
                    "there is no printenv here; a password or passphrase needs an askpass program",
                )
            })?;
        if prompts.iter().any(|prompt| prompt.contains('=')) {
            return Err(config(
                "with '=' in the user name or key path, a secret needs an askpass program",
            ));
        }
        let leaks = |(name, _): &(String, String)| {
            ["SendEnv", "Include"]
                .iter()
                .any(|bad| name.eq_ignore_ascii_case(bad))
        };
        if self.options.iter().any(leaks) {
            return Err(config(
                "with SendEnv or Include, a password or passphrase needs an askpass program",
            ));
        }
        command.env("SSH_ASKPASS", printenv);
        for prompt in prompts {
            command.env(prompt, value);
        }
        Ok(())
    }
}

/// The question `ssh` asks for a password, also as older versions shorten it.
/// `host` is the name the host key is looked up by.
fn password_prompts(user: &str, host: &str) -> Vec<String> {
    vec![
        format!("{user}@{host}'s password: "),
        format!("{}@{}'s password: ", cut(user, 30), cut(host, 128)),
    ]
}

/// The question `ssh` asks for the passphrase of the key at `path`.
fn passphrase_prompts(path: &Path) -> Result<Vec<String>> {
    let path = text(path)?;
    if path.len() > 100 && !path.is_char_boundary(100) {
        return Err(config(
            "the path of the key has a character across byte 100, where ssh cuts its prompt",
        ));
    }
    Ok(vec![
        format!("Enter passphrase for key '{}': ", cut(path, 100)),
        format!("Enter passphrase for key '{path}': "),
    ])
}

/// The first `max` bytes of `s`, as C's `%.*s`. User and host are ASCII or
/// cut on a boundary.
fn cut(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn config(text: impl Into<String>) -> Error {
    Error::InvalidConfig(text.into())
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// `ssh` also takes `user@host` and `ssh://` here. Neither gets through.
fn check_host(host: &str) -> Result<()> {
    let valid = if host.contains(':') {
        let (address, scope) = host.split_once('%').unwrap_or((host, "0"));
        address.parse::<Ipv6Addr>().is_ok()
            && !scope.is_empty()
            && scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    } else {
        host.len() <= 253
            && host.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && !host.contains("..")
    };
    if valid {
        Ok(())
    } else {
        Err(config(format!("{host:?} is not a host name or address")))
    }
}

/// The characters refused here are those `ssh` refuses too.
fn check_user(user: &str) -> Result<()> {
    let bad = |c: char| c.is_control() || "'`\";&<>|(){}$".contains(c);
    if user.is_empty() || user.starts_with('-') || user.ends_with('\\') || user.contains(bad) {
        return Err(config(format!("{user:?} is not a usable user name")));
    }
    Ok(())
}

/// An absolute path cannot start with `-` or `~`, or be the word `none`.
fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path)
        .map_err(|error| config(format!("the path {} is unusable: {error}", path.display())))
}

/// Check now what `ssh` would only mention in passing.
fn readable(path: &Path, what: &str) -> Result<PathBuf> {
    let path = absolute(path)?;
    // Opening something like a named pipe could block.
    let result = std::fs::metadata(&path).and_then(|meta| {
        if meta.is_file() {
            std::fs::File::open(&path).map(drop)
        } else {
            Err(std::io::Error::other("not a regular file"))
        }
    });
    match result {
        Ok(()) => Ok(path),
        Err(error) => Err(config(format!(
            "cannot read {what} {}: {error}",
            path.display()
        ))),
    }
}

fn text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| config(format!("the path {} is not UTF-8", path.display())))
}

/// A path as one word for the option parser, safe from its expansions.
fn quote(path: &Path) -> Result<String> {
    let path = text(path)?;
    if path.contains(|c: char| c.is_control()) || path.contains("${") {
        return Err(config(format!("ssh cannot take the path {path:?}")));
    }
    let mut quoted = String::from("\"");
    for c in path.chars() {
        match c {
            '"' | '\\' => quoted.extend(['\\', c]),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

/// Say why `ssh` ended before there was a session.
///
/// The categories rest on the wording of OpenSSH, and whole lines are
/// compared. Anything else is reported as a failed connection, with the text.
pub(crate) fn startup_error(is_ssh: bool, failure: Failure) -> Error {
    if !is_ssh {
        return Error::Connect(failure);
    }
    classify(failure)
}

fn classify(failure: Failure) -> Error {
    let mut lines = failure.message.lines().map(str::trim_end);
    if lines
        .clone()
        .any(|line| line == "Host key verification failed.")
    {
        return Error::HostKey(failure);
    }
    let denied = |line: &str| {
        line.split_once(": Permission denied (")
            .is_some_and(|(peer, methods)| !peer.contains(' ') && methods.ends_with(")."))
            || line.ends_with(": Too many authentication failures")
    };
    if lines.any(denied) {
        return Error::Authentication(failure);
    }
    Error::Connect(failure)
}

/// The end of what a process writes to standard error.
#[derive(Debug, Default)]
pub(crate) struct Tail {
    bytes: Vec<u8>,
    cut: bool,
    read_error: Option<PipeFailure>,
    /// Whether the stream has ended.
    pub(crate) ended: bool,
    /// Whom to wake when it ends.
    #[cfg(feature = "tokio")]
    pub(crate) waker: Option<std::task::Waker>,
}

impl Tail {
    pub(crate) fn record_read_error(&mut self, error: &std::io::Error) {
        self.read_error = Some(PipeFailure::new("reading process stderr", error));
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        if self.bytes.len() > crate::limits::STDERR_TAIL {
            self.bytes
                .drain(..self.bytes.len() - crate::limits::STDERR_TAIL);
            self.cut = true;
        }
    }

    pub(crate) fn failure(&self, exit: Option<OsString>) -> Failure {
        let text = sanitize(self.bytes.strip_suffix(b"\r\n").unwrap_or(&self.bytes));
        // sanitize has turned the CR of every CRLF into visible text.
        let text = text.replace("\\r\n", "\n");
        let mut text = text.trim();
        if self.cut {
            // The first line has lost its start and could now read as another.
            text = text.split_once('\n').map_or("", |(_, rest)| rest);
        }
        Failure {
            exit: exit.map(|exit| exit.to_string_lossy().into_owned()),
            message: text.to_owned(),
            io: self.read_error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_cannot_carry_options_users_or_urls() {
        for host in ["example.com", "a_b", "10.0.0.1", "::1", "fe80::1%eth0"] {
            assert!(check_host(host).is_ok(), "{host}");
        }
        for host in [
            "",
            "-oProxyCommand=x",
            "a b",
            "u@h",
            "ssh://h",
            "h/x",
            "h\n",
            "h\0",
            "$(x)",
            "[::1]",
            "a:22",
            "::1%",
            "::1%-x;y",
            "..",
            "a..b",
        ] {
            assert!(check_host(host).is_err(), "{host:?}");
        }
    }

    #[test]
    fn users_cannot_carry_options_or_shell_syntax() {
        for user in ["alice", "svc@corp.example", "DOMAIN\\alice", "a-b", "a b"] {
            assert!(check_user(user).is_ok(), "{user}");
        }
        for user in ["", "-oProxyCommand=x", "a;b", "$(x)", "a`b`", "a\nb", "a\\"] {
            assert!(check_user(user).is_err(), "{user:?}");
        }
    }

    #[test]
    fn paths_are_one_literal_word() {
        assert_eq!(
            quote(Path::new(r#"/a b/%h "x" \ #~"#)).unwrap(),
            r#""/a b/%%h \"x\" \\ #~""#
        );
        assert!(quote(Path::new("/a/${HOME}")).is_err());
        assert!(quote(Path::new("/a\nb")).is_err());
    }

    #[test]
    fn secrets_ssh_would_garble_are_refused() {
        assert!(Secret::new("x".repeat(1023)).checked().is_ok());
        for bad in [
            String::new(),
            "x".repeat(1024),
            "a\nb".into(),
            "a\rb".into(),
            "a\0".into(),
        ] {
            assert!(Secret::new(bad).checked().is_err());
        }
        assert_eq!(format!("{:?}", Secret::new("hunter2")), "Secret(..)");
    }

    #[test]
    fn failures_are_sorted_by_whole_lines() {
        let sort = |text: &str| {
            let mut tail = Tail::default();
            tail.push(text.as_bytes());
            classify(tail.failure(None))
        };
        assert!(matches!(
            sort("No ED25519 host key is known for h.\r\nHost key verification failed.\r\n"),
            Error::HostKey(_)
        ));
        assert!(matches!(
            sort("u@h: Permission denied (publickey,password).\r\n"),
            Error::Authentication(_)
        ));
        for other in [
            "ssh: connect to host h port 22: Connection refused",
            "Received disconnect from h port 22:2: Host key verification failed.",
            "bash: line 1: /x: Permission denied",
            "",
        ] {
            assert!(matches!(sort(other), Error::Connect(_)), "{other}");
        }
    }

    #[test]
    fn a_cut_line_is_dropped() {
        let mut tail = Tail::default();
        tail.push(&vec![b'x'; crate::limits::STDERR_TAIL]);
        tail.push(b"\nlast\x1b[2J\n");
        assert_eq!(tail.failure(None).message, "last\\u{1b}[2J");
    }

    #[test]
    fn connect_timeout_rounds_up_for_openssh() {
        let cfg = SshConfig::new("example.invalid");
        let timeout = Duration::from_millis(1900);
        let command = cfg.command(timeout).unwrap().into_command();
        assert!(command.get_args().any(|arg| arg == "ConnectTimeout=2"));
        let start = std::time::Instant::now();
        assert_eq!(
            crate::limits::deadline(start, timeout).unwrap() - start,
            timeout
        );
        assert!(cfg.command(Duration::ZERO).is_err());
        assert!(cfg.command(crate::limits::MAX_TIMEOUT + timeout).is_err());
    }
}
