//! The `ssh` command line, and what its failures mean.
//!
//! Values from the caller cross three parsers on their way: the argument list,
//! the option parser of `ssh`, and its `%` and `${}` expansion. Each value is
//! checked or quoted for all of them.

use std::ffi::OsString;
use std::fmt;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::ForeignText;
use crate::SessionTimeout;
use crate::error::{Error, Failure, RequiredBy, Result, Setting, SettingFault};
use crate::process::HostKeyLog;
#[cfg(test)]
use crate::process::ProcessFailure;

/// A password or a passphrase. Its `Debug` output hides the value.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    /// Wrap a secret.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// OpenSSH readpass.c ssh_askpass reads one line of at most 1023 bytes and drops the rest without
    /// a word, so anything longer would be sent wrong.
    fn checked(&self, setting: Setting) -> Result<&str> {
        const MAX: usize = 1023;
        let fault = if self.0.is_empty() {
            SettingFault::Empty
        } else if self.0.len() > MAX {
            SettingFault::TooLong { max: MAX }
        } else if self.0.contains(['\r', '\n', '\0']) {
            SettingFault::LineBreakOrNul
        } else {
            return Ok(&self.0);
        };
        Err(Error::config(setting, fault))
    }
}

impl Drop for Secret {
    #[allow(unsafe_code, reason = "wipe the owned allocation with volatile stores")]
    fn drop(&mut self) {
        // SAFETY: this is the exclusively borrowed backing allocation of
        // the secret. Zero is valid UTF-8 and the initialized length is unchanged.
        unsafe {
            let bytes = self.0.as_mut_vec();
            for byte in &mut *bytes {
                std::ptr::write_volatile(byte, 0);
            }
            for byte in bytes.spare_capacity_mut() {
                std::ptr::write_volatile(byte.as_mut_ptr(), 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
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
#[derive(Debug, Clone, Default)]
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
#[non_exhaustive]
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
#[non_exhaustive]
pub enum SshConfigFile {
    /// None. `ssh` gets a small, fixed environment too.
    #[default]
    Isolated,
    /// The user's and the system's. These can redirect the connection, change
    /// the name a host key is looked up by, and run commands, so they are
    /// trusted like this program. `ssh` inherits the environment.
    /// Requires OpenSSH 8.7 for the options that keep stdin and the process attached.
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

/// An SSH command template with paths and environment resolved at validation time.
///
/// The template may hold credentials in its environment. Its debug output is
/// redacted, and it should be kept only as long as reconnects are needed.
pub struct ValidatedSshConfig(SshCommand);

impl fmt::Debug for ValidatedSshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedSshConfig").finish_non_exhaustive()
    }
}

impl ValidatedSshConfig {
    /// Build a fresh command without re-reading the caller's working directory,
    /// environment, or configuration settings.
    pub fn command(&self, connect_timeout: SessionTimeout) -> SshCommand {
        let mut command = self.0.clone();
        command.connect_timeout = connect_timeout;
        command
    }
}

fn connect_timeout_arg(command: &mut Command, timeout: Duration) {
    // OpenSSH accepts whole seconds. The driver enforces the precise deadline.
    let seconds = timeout.as_secs() + u64::from(timeout.subsec_nanos() != 0);
    command.arg("-o").arg(format!("ConnectTimeout={seconds}"));
}

impl fmt::Debug for SshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConfig").finish_non_exhaustive()
    }
}

/// A prepared OpenSSH command with redacted debug output.
#[derive(Clone)]
pub struct SshCommand {
    program: OsString,
    args: Vec<OsString>,
    environment: Environment,
    overrides: Vec<(OsString, OsString)>,
    host_key_policy: HostKeyPolicy,
    connect_timeout: SessionTimeout,
}

#[derive(Clone)]
enum Environment {
    Isolated(Vec<(OsString, OsString)>),
    Inherit,
    Snapshot(Vec<(OsString, OsString)>),
}

impl fmt::Debug for SshCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshCommand").finish_non_exhaustive()
    }
}

impl SshCommand {
    /// Extract the command for spawning. Its environment can contain credentials.
    pub fn into_command(self) -> Command {
        self.render(None)
    }

    fn render(self, log: Option<&HostKeyLog>) -> Command {
        let mut command = Command::new(self.program);
        if let Some(log) = log {
            // Keep OpenSSH's own messages separate from remote channel stderr.
            command
                .arg("-E")
                .arg(log.path())
                .args(["-o", "LogVerbose=*sshconnect.c:check_host_key():*"]);
        }
        connect_timeout_arg(&mut command, self.connect_timeout.get());
        command.args(self.args);
        match self.environment {
            Environment::Isolated(vars) | Environment::Snapshot(vars) => {
                command.env_clear().envs(vars);
            }
            Environment::Inherit => {}
        }
        command.envs(self.overrides);
        crate::process::pipe_stdio(&mut command);
        command
    }

    pub(crate) fn launch(self) -> SshLaunch {
        let log = if self.host_key_policy == HostKeyPolicy::AcceptNew {
            HostKeyLog::new().map(std::sync::Arc::new)
        } else {
            None
        };
        SshLaunch {
            command: self.render(log.as_deref()),
            startup: Startup { log },
        }
    }
}

pub(crate) struct SshLaunch {
    pub(crate) command: Command,
    pub(crate) startup: Startup,
}

pub(crate) struct Startup {
    pub(crate) log: Option<std::sync::Arc<HostKeyLog>>,
}

impl Startup {
    pub(crate) fn finish(&self) -> Option<ForeignText> {
        self.log.as_deref().map(HostKeyLog::finish)
    }

    /// Both what `ssh` has said of itself and what came through it, where the
    /// two are apart.
    pub(crate) fn join(failure: &mut Failure, log: Option<ForeignText>) {
        let Some(log) = log.filter(|text| !text.is_empty()) else {
            return;
        };
        let mut both = log.as_bytes().to_vec();
        if !failure.message.is_empty() {
            both.push(b'\n');
            both.extend_from_slice(failure.message.as_bytes());
        }
        failure.message = ForeignText::new(both);
    }

    pub(crate) fn classify(mut failure: Failure, log: Option<ForeignText>) -> Error {
        if let Some(message) = log.filter(|text| !text.is_empty()) {
            let stderr = std::mem::replace(&mut failure.message, message);
            return match classify(failure) {
                Error::Connect(mut failure) if !stderr.is_empty() => {
                    failure.message = stderr;
                    Error::Connect(failure)
                }
                error => error,
            };
        }
        classify(failure)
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

    /// The `ssh` program to run. By default `/usr/bin/ssh` if it can be run, or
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

    /// Resolve local settings once for subsequent connections.
    pub fn validate(&self) -> Result<ValidatedSshConfig> {
        let mut config = self.clone();
        let program = config.ssh_program();
        config.program = Some(resolve_program(&program)?);
        let mut command = config.command(SessionTimeout::new(Duration::from_secs(1))?)?;
        if matches!(command.environment, Environment::Inherit) {
            command.environment = Environment::Snapshot(std::env::vars_os().collect());
        }
        Ok(ValidatedSshConfig(command))
    }

    /// Check the settings and build the command. Its standard streams are
    /// pipes.
    pub fn command(&self, connect_timeout: SessionTimeout) -> Result<SshCommand> {
        check_host(&self.host)?;
        let isolated = matches!(self.config, SshConfigFile::Isolated);
        let mut args = Vec::new();
        match &self.config {
            SshConfigFile::Isolated => args.extend(["-F", "none"].map(OsString::from)),
            SshConfigFile::User => {}
            SshConfigFile::File(path) => {
                args.extend([
                    OsString::from("-F"),
                    readable(path, Setting::ConfigFile)?.into_os_string(),
                ]);
            }
        }
        // Options in front win, so these hold against everything after them. That
        // goes for `-p` and `-l` too, which an earlier `-o Port` or `-o User`
        // would silently replace.
        if let Some(port) = self.port {
            if port == 0 {
                return Err(Error::config(Setting::Port, SettingFault::OutOfRange));
            }
            args.extend([OsString::from("-p"), OsString::from(port.to_string())]);
        }
        if let Some(user) = &self.user {
            check_user(user)?;
            args.extend(["-l", user].map(OsString::from));
        }
        let mut set = |name: &str, value: &str| {
            args.extend([
                OsString::from("-o"),
                OsString::from(format!("{name}={value}")),
            ]);
        };
        // At this level the server's banner is not shown, so it cannot pose
        // as a message from ssh. That of a jump host is, as its ssh has a level
        // of its own.
        set("LogLevel", "ERROR");
        set("RequestTTY", "no");
        set("ClearAllForwardings", "yes");
        // This OpenSSH 8.5 option is inert with all forwards cleared. Older
        // clients fail in their option parser before they can prompt on a tty.
        set("PermitRemoteOpen", "none");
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
                HostKeyPolicy::Strict => readable(path, Setting::KnownHosts)?,
                HostKeyPolicy::AcceptNew => absolute(path, Setting::KnownHosts)?,
            };
            set("UserKnownHostsFile", &quote(&path, Setting::KnownHosts)?);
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
                    return Err(required(Setting::User, RequiredBy::Password));
                };
                prompts = password_prompts(user, &name);
                Some(secret)
            }
            Auth::Key { path, passphrase } => {
                let path = readable(path, Setting::PrivateKey)?;
                set("PreferredAuthentications", "publickey");
                set("IdentitiesOnly", "yes");
                set("IdentityAgent", "none");
                set("NumberOfPasswordPrompts", "1");
                set("IdentityFile", &quote(&path, Setting::PrivateKey)?);
                if passphrase.is_some() {
                    prompts = passphrase_prompts(&path)?;
                }
                passphrase.as_ref()
            }
        };
        set("BatchMode", if secret.is_some() { "no" } else { "yes" });
        for (index, (name, value)) in self.options.iter().enumerate() {
            if name.is_empty() {
                return Err(Error::config(
                    Setting::OptionName(index),
                    SettingFault::Empty,
                ));
            }
            if !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(Error::config(
                    Setting::OptionName(index),
                    SettingFault::NotAlphanumeric,
                ));
            }
            if value.contains(['\r', '\n', '\0']) {
                return Err(Error::config(
                    Setting::OptionValue(index),
                    SettingFault::LineBreakOrNul,
                ));
            }
            set(name, value);
        }

        args.extend(["-s", "--", &self.host, "sftp"].map(OsString::from));
        let mut overrides = Vec::new();
        self.set_askpass(&mut overrides, secret, &prompts, isolated)?;
        Ok(SshCommand {
            program: self.ssh_program().into_os_string(),
            args,
            environment: if isolated {
                Environment::Isolated(self.isolated_environment())
            } else {
                Environment::Inherit
            },
            overrides,
            host_key_policy: self.host_key_policy,
            connect_timeout,
        })
    }

    fn ssh_program(&self) -> PathBuf {
        match &self.program {
            Some(path) => path.clone(),
            None => {
                let usual = PathBuf::from("/usr/bin/ssh");
                if executable(&usual, Setting::Program).is_ok() {
                    usual
                } else {
                    PathBuf::from("ssh")
                }
            }
        }
    }

    /// Variables can make `ssh` load libraries or run programs, so it gets
    /// only those it needs.
    fn isolated_environment(&self) -> Vec<(OsString, OsString)> {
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
        let agent = matches!(self.auth, Auth::Default).then_some("SSH_AUTH_SOCK");
        KEEP.iter()
            .copied()
            .chain(agent)
            .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(name), value)))
            .collect()
    }

    /// With `force`, `ssh` takes every answer from the askpass program and
    /// never opens the terminal. Other `ssh` processes it starts, such as for
    /// a jump host, inherit that.
    fn set_askpass(
        &self,
        overrides: &mut Vec<(OsString, OsString)>,
        secret: Option<&Secret>,
        prompts: &[String],
        isolated: bool,
    ) -> Result<()> {
        overrides.push(("SSH_ASKPASS_REQUIRE".into(), "force".into()));
        // A file that cannot be executed, which answers every question with
        // nothing.
        overrides.push(("SSH_ASKPASS".into(), null_device().into()));
        let Some(secret) = secret else {
            return Ok(());
        };
        if let Some(program) = &self.askpass {
            let program = absolute(program, Setting::Askpass)?;
            overrides.push(("SSH_ASKPASS".into(), program.into_os_string()));
            return Ok(());
        }
        // The secret, and what its prompt is made of besides the checked host.
        let (kind, asked) = match self.auth {
            Auth::Key { .. } => (Setting::Passphrase, Setting::PrivateKey),
            Auth::Default | Auth::Password(_) => (Setting::Password, Setting::User),
        };
        let value = secret.checked(kind)?;
        let needed = |by| required(Setting::Askpass, by);
        if !isolated {
            return Err(needed(RequiredBy::ConfigFile));
        }
        let printenv = printenv_program().ok_or_else(|| needed(RequiredBy::NoBuiltInAskpass))?;
        if prompts.iter().any(|prompt| prompt.contains('=')) {
            return Err(needed(RequiredBy::EqualsSign(asked)));
        }
        let leaks = |(name, _): &(String, String)| {
            ["SendEnv", "Include"]
                .iter()
                .any(|bad| name.eq_ignore_ascii_case(bad))
        };
        if let Some(index) = self.options.iter().position(leaks) {
            return Err(needed(RequiredBy::LeakingOption(index)));
        }
        overrides.push(("SSH_ASKPASS".into(), printenv.as_os_str().to_owned()));
        for prompt in prompts {
            overrides.push((prompt.into(), value.into()));
        }
        Ok(())
    }
}

/// Mirrors OpenSSH sshconnect2.c userauth_passwd, including its older byte cuts.
/// `host` is the name the host key is looked up by.
fn password_prompts(user: &str, host: &str) -> Vec<String> {
    vec![
        format!("{user}@{host}'s password: "),
        format!("{}@{}'s password: ", cut(user, 30), cut(host, 128)),
    ]
}

/// Mirrors OpenSSH sshconnect2.c load_identity_file, including the older byte cut.
fn passphrase_prompts(path: &Path) -> Result<Vec<String>> {
    let path = text(path, Setting::PrivateKey)?;
    if path.len() > 100 && !path.is_char_boundary(100) {
        return Err(Error::config(
            Setting::PrivateKey,
            SettingFault::CutByPrompt,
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

fn resolve_program(program: &Path) -> Result<PathBuf> {
    let setting = Setting::Program;
    if program.as_os_str().is_empty() {
        return Err(Error::config(setting, SettingFault::Empty));
    }
    // Only a bare name is searched for, which `/`, `..` and `name/` are not.
    if program.file_name() != Some(program.as_os_str()) {
        let path = absolute(program, setting)?;
        executable(&path, setting)?;
        return Ok(path);
    }
    // One place without it says nothing about the next, so the reasons of
    // the single places are not reported.
    let found = |search_path: OsString| {
        std::env::split_paths(&search_path).find_map(|dir| {
            let mut candidate = absolute(&dir.join(program), setting).ok()?;
            if cfg!(windows) && candidate.extension().is_none() {
                candidate.set_extension("exe");
            }
            executable(&candidate, setting).ok().map(|()| candidate)
        })
    };
    std::env::var_os("PATH")
        .and_then(found)
        .ok_or_else(|| Error::config(setting, SettingFault::ProgramNotFound))
}

fn executable(path: &Path, setting: Setting) -> Result<()> {
    let metadata = path
        .metadata()
        .map_err(|source| Error::unreadable(setting, source))?;
    if !metadata.is_file() {
        return Err(Error::config(setting, SettingFault::NotAFile));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(Error::config(setting, SettingFault::NotExecutable));
        }
    }
    Ok(())
}

fn printenv_program() -> Option<&'static Path> {
    // The stock Windows OpenSSH installation has no printenv. Require a
    // caller-selected helper there instead of using an arbitrary PATH entry.
    if cfg!(windows) {
        return None;
    }
    ["/usr/bin/printenv", "/bin/printenv"]
        .into_iter()
        .map(Path::new)
        .find(|path| executable(path, Setting::Askpass).is_ok())
}

fn required(setting: Setting, by: RequiredBy) -> Error {
    Error::config(setting, SettingFault::Required(by))
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// `ssh` also takes `user@host` and `ssh://` here. Neither gets through.
fn check_host(host: &str) -> Result<()> {
    if host.is_empty() {
        return Err(Error::config(Setting::Host, SettingFault::Empty));
    }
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
        Err(Error::config(Setting::Host, SettingFault::NotAHost))
    }
}

/// The characters refused here are those `ssh` refuses too.
fn check_user(user: &str) -> Result<()> {
    let bad = |c: char| c.is_control() || "'`\";&<>|(){}$".contains(c);
    if user.is_empty() {
        return Err(Error::config(Setting::User, SettingFault::Empty));
    }
    if user.starts_with('-') || user.ends_with('\\') || user.contains(bad) {
        return Err(Error::config(Setting::User, SettingFault::UnsafeText));
    }
    Ok(())
}

/// An absolute path cannot start with `-` or `~`, or be the word `none`.
fn absolute(path: &Path, setting: Setting) -> Result<PathBuf> {
    let mut absolute =
        std::path::absolute(path).map_err(|source| Error::unresolved(setting, source))?;
    // `file/.` names no file. The standard library drops the dot, but keeps a
    // slash, which says the same.
    if path.as_os_str().as_encoded_bytes().ends_with(b"/.") {
        absolute.push("");
    }
    Ok(absolute)
}

/// Check now what `ssh` would only mention in passing.
fn readable(path: &Path, setting: Setting) -> Result<PathBuf> {
    let path = absolute(path, setting)?;
    let unreadable = |source| Error::unreadable(setting, source);
    // Opening something like a named pipe could block.
    if !path.metadata().map_err(unreadable)?.is_file() {
        return Err(Error::config(setting, SettingFault::NotAFile));
    }
    std::fs::File::open(&path).map_err(unreadable)?;
    Ok(path)
}

fn text(path: &Path, setting: Setting) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::config(setting, SettingFault::NotUtf8))
}

/// A path as one word for the option parser, safe from its expansions.
fn quote(path: &Path, setting: Setting) -> Result<String> {
    let path = text(path, setting)?;
    if path.contains(|c: char| c.is_control()) || path.contains("${") {
        return Err(Error::config(setting, SettingFault::UnquotablePath));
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

fn classify(failure: Failure) -> Error {
    let verdict = verdict(&failure.message.to_string_lossy());
    match verdict {
        Some(Verdict::HostKey) => Error::HostKey(failure),
        Some(Verdict::Denied) => Error::Authentication(failure),
        None => Error::Connect(failure),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    HostKey,
    Denied,
}

/// What `ssh` says about the login. The first line that says something decides,
/// since the server can make up any line behind one that quotes it.
fn verdict(text: &str) -> Option<Verdict> {
    for line in text.lines().map(|line| line.trim_end_matches(' ')) {
        if line == "Host key verification failed." {
            return Some(Verdict::HostKey);
        }
        if is_denial(line) {
            return Some(Verdict::Denied);
        }
        if quotes_server(line) {
            return None;
        }
    }
    None
}

/// OpenSSH sshconnect2.c userauth writes `user@host: Permission denied (methods).`
/// The methods are the server's text, so a line break or their length can take
/// away how the line ends. The other denial is all the server's text: whoever
/// refuses us can as well say so.
fn is_denial(line: &str) -> bool {
    let by_ssh = line
        .split_once(": Permission denied (")
        .and_then(|(peer, _)| peer.rsplit_once('@'))
        .is_some_and(|(user, host)| {
            !user.is_empty() && !user.contains(": ") && !host.is_empty() && !host.contains(' ')
        });
    let by_server = line.starts_with("Received disconnect from ")
        && line.ends_with(": Too many authentication failures");
    by_ssh || by_server
}

/// Whether `ssh` quotes the server in this line. Up to OpenSSH 10.6, log.c
/// do_log escapes control characters on standard error and in an `-E` file, but
/// neither line feeds nor carriage returns. So what the server says can go on in
/// lines that look like those of `ssh`. The end of the quotation cannot be told,
/// and after most of these `ssh` ends anyway.
pub(crate) fn quotes_server(line: &str) -> bool {
    [
        // packet.c
        "Received disconnect from ",
        "Unable to negotiate with ",
        // sshconnect2.c
        "server replied to PK_OK with signature type ",
        // channels.c, for the connection through a jump host
        ": open failed: ",
    ]
    .iter()
    .any(|quoting| line.contains(quoting))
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

    /// Any setting can be given a whole URL by mistake. The error says which
    /// setting it was and what is wrong, and nothing of the text.
    #[test]
    fn refused_settings_are_named_and_never_quoted() {
        use crate::Sftp;
        use SettingFault as Fault;

        const PASTED: &str = "ssh://u5er:pa55word@h0st/pa7h?t0ken=qu3ry";
        const MARKERS: [&str; 6] = ["u5er", "pa55word", "h0st", "pa7h", "t0ken", "qu3ry"];
        let config = || SshConfig::new("h");
        let secret = |text: &str| config().user("u5er").auth(Auth::Password(text.into()));
        let key = |path: &str| {
            config().auth(Auth::Key {
                path: path.into(),
                passphrase: Some("pa55word\n".into()),
            })
        };
        let refused = |config: SshConfig| {
            let timeout = SessionTimeout::new(Duration::from_secs(1)).unwrap();
            config.command(timeout).unwrap_err()
        };
        let own = std::env::current_exe().unwrap();
        let own = own.to_str().unwrap();
        let needs = |by| (Setting::Askpass, Fault::Required(by));
        let pasted_with = |end: &str| format!("{PASTED}{end}");

        let mut cases = vec![
            (refused(SshConfig::new("")), (Setting::Host, Fault::Empty)),
            (
                refused(SshConfig::new(PASTED)),
                (Setting::Host, Fault::NotAHost),
            ),
            (
                refused(config().port(0)),
                (Setting::Port, Fault::OutOfRange),
            ),
            (refused(config().user("")), (Setting::User, Fault::Empty)),
            (
                refused(config().user(pasted_with(";"))),
                (Setting::User, Fault::UnsafeText),
            ),
            (
                refused(config().auth(Auth::Password("pa55word".into()))),
                (Setting::User, Fault::Required(RequiredBy::Password)),
            ),
            (refused(secret("")), (Setting::Password, Fault::Empty)),
            (
                refused(secret(&pasted_with("\0"))),
                (Setting::Password, Fault::LineBreakOrNul),
            ),
            (
                refused(secret(&PASTED.repeat(30))),
                (Setting::Password, Fault::TooLong { max: 1023 }),
            ),
            (
                refused(key(own)),
                (Setting::Passphrase, Fault::LineBreakOrNul),
            ),
            (
                refused(key(PASTED)),
                (Setting::PrivateKey, Fault::Unreadable),
            ),
            (
                refused(config().known_hosts(PASTED)),
                (Setting::KnownHosts, Fault::Unreadable),
            ),
            (
                refused(config().known_hosts(std::env::temp_dir())),
                (Setting::KnownHosts, Fault::NotAFile),
            ),
            (
                refused(
                    config()
                        .known_hosts("pa7h${qu3ry}")
                        .host_key_policy(HostKeyPolicy::AcceptNew),
                ),
                (Setting::KnownHosts, Fault::UnquotablePath),
            ),
            (
                refused(config().config_file(SshConfigFile::File(PASTED.into()))),
                (Setting::ConfigFile, Fault::Unreadable),
            ),
            (
                refused(secret("pa55word").askpass("")),
                (Setting::Askpass, Fault::Unresolved),
            ),
            (
                refused(secret("pa55word").config_file(SshConfigFile::User)),
                needs(RequiredBy::ConfigFile),
            ),
            (
                refused(config().option("", PASTED)),
                (Setting::OptionName(0), Fault::Empty),
            ),
            (
                refused(config().option("Good", PASTED).option(PASTED, PASTED)),
                (Setting::OptionName(1), Fault::NotAlphanumeric),
            ),
            (
                refused(config().option("t0ken", pasted_with("\n"))),
                (Setting::OptionValue(0), Fault::LineBreakOrNul),
            ),
            (
                config().program("").validate().unwrap_err(),
                (Setting::Program, Fault::Empty),
            ),
            (
                config().program(PASTED).validate().unwrap_err(),
                (Setting::Program, Fault::Unreadable),
            ),
            (
                config()
                    .program(std::env::temp_dir())
                    .validate()
                    .unwrap_err(),
                (Setting::Program, Fault::NotAFile),
            ),
            (
                config().program("qu3ry").validate().unwrap_err(),
                (Setting::Program, Fault::ProgramNotFound),
            ),
            (
                config().program("..").validate().unwrap_err(),
                (Setting::Program, Fault::NotAFile),
            ),
        ];
        if cfg!(unix) {
            for path in [format!("{own}/."), format!("{own}/")] {
                cases.push((
                    config().program(&path).validate().unwrap_err(),
                    (Setting::Program, Fault::Unreadable),
                ));
                cases.push((
                    refused(config().known_hosts(&path)),
                    (Setting::KnownHosts, Fault::Unreadable),
                ));
            }
            let cut = format!("/{}é", "x".repeat(98));
            assert!(matches!(
                passphrase_prompts(Path::new(&cut)),
                Err(Error::InvalidConfig(error)) if error.fault() == Fault::CutByPrompt
            ));
            cases.extend([
                (
                    refused(secret("pa55word").user("u5er=x")),
                    needs(RequiredBy::EqualsSign(Setting::User)),
                ),
                (
                    refused(
                        secret("pa55word")
                            .option("Good", PASTED)
                            .option("sendenv", PASTED),
                    ),
                    needs(RequiredBy::LeakingOption(1)),
                ),
            ]);
        }
        let quiet = |shown: String| {
            for marker in MARKERS {
                assert!(!shown.contains(marker), "{shown}");
            }
        };
        let check = |error: Error| {
            quiet(format!("{error} {error:?} {error:#?}"));
            let error = std::io::Error::from(error);
            quiet(format!("{error} {error:?} {error:#?}"));
            error.kind()
        };
        for (error, expected) in cases {
            let Error::InvalidConfig(invalid) = &error else {
                panic!("{error:?}");
            };
            assert_eq!((invalid.setting(), invalid.fault()), expected);
            let cause = std::error::Error::source(&error);
            if matches!(expected.1, Fault::Unresolved | Fault::Unreadable) {
                assert!(cause.unwrap().is::<std::io::Error>(), "{error}");
            } else {
                assert!(cause.is_none(), "{error}");
            }
            assert_eq!(check(error), std::io::ErrorKind::InvalidInput);
        }
        // Even a cause that quotes the text is only there for who asks for it.
        let quoting = std::io::Error::other(PASTED);
        let error = Error::unreadable(Setting::PrivateKey, quoting);
        let cause = std::error::Error::source(&error).unwrap();
        assert_eq!(cause.to_string(), PASTED);
        assert!(format!("{error:?}").contains("Other"), "{error:?}");
        check(error);
        // Without `validate`, a program is found missing when it is started.
        let error = Sftp::connect(&config().program(PASTED)).unwrap_err();
        assert!(matches!(error, Error::Spawn { .. }), "{error}");
        check(error);
    }

    #[test]
    fn paths_are_one_literal_word() {
        assert_eq!(
            quote(Path::new(r#"/a b/%h "x" \ #~"#), Setting::PrivateKey).unwrap(),
            r#""/a b/%%h \"x\" \\ #~""#
        );
        for bad in ["/a/${HOME}", "/a\nb"] {
            assert!(quote(Path::new(bad), Setting::PrivateKey).is_err());
        }
    }

    #[test]
    fn secrets_ssh_would_garble_are_refused() {
        assert!(
            Secret::new("x".repeat(1023))
                .checked(Setting::Password)
                .is_ok()
        );
        for bad in [
            String::new(),
            "x".repeat(1024),
            "a\nb".into(),
            "a\rb".into(),
            "a\0".into(),
        ] {
            assert!(Secret::new(bad).checked(Setting::Password).is_err());
        }
        assert_eq!(format!("{:?}", Secret::new("hunter2")), "Secret(..)");
    }

    #[test]
    fn failures_are_sorted_by_whole_lines() {
        let sort = |text: &str| {
            let mut tail = ProcessFailure::default();
            tail.push(text.as_bytes());
            classify(tail.failure())
        };
        assert!(matches!(
            sort("No ED25519 host key is known for h.\r\nHost key verification failed.\r\n"),
            Error::HostKey(_)
        ));
        assert!(matches!(
            sort("u@h: Permission denied (publickey,password).\r\n"),
            Error::Authentication(_)
        ));
        for denied in [
            "a b@h: Permission denied (publickey).",
            "corp\\u@x@h: Permission denied (publickey).",
            "Received disconnect from ::1 port 22:2: Too many authentication failures",
        ] {
            assert!(matches!(sort(denied), Error::Authentication(_)), "{denied}");
        }
        for other in [
            "ssh: connect to host h port 22: Connection refused",
            "Received disconnect from h port 22:2: Host key verification failed.",
            "Received disconnect from h port 22:2: u@h: Permission denied (publickey).",
            "bash: line 1: /x: Permission denied",
            "bash: line 1: /a@b: Permission denied (x).",
            "",
        ] {
            assert!(matches!(sort(other), Error::Connect(_)), "{other}");
        }
    }

    #[test]
    fn the_server_cannot_add_lines_of_ssh() {
        let forged = [
            "Host key verification failed.",
            "u@h: Permission denied (publickey).",
        ];
        for quoting in [
            "Received disconnect from 10.0.0.1 port 22:11: bye",
            "Unable to negotiate with 10.0.0.1 port 22: no matching host key type found. \
             Their offer: x",
            "input_userauth_pk_ok: server replied to PK_OK with signature type x",
            "channel 0: open failed: connect failed: x",
        ] {
            for forged in forged {
                let text = format!("{quoting}\n{forged}\r\n");
                assert_eq!(verdict(&text), None, "{text:?}");
            }
        }
        // What ssh itself said before that still counts, and nothing the server
        // adds to it can hide it or make something else of it.
        for (text, expected) in [
            (
                "Host key verification failed.\nu@h: Permission denied (publickey).",
                Verdict::HostKey,
            ),
            (
                "u@h: Permission denied (publickey\nHost key verification failed.\n).",
                Verdict::Denied,
            ),
            ("u@h: Permission denied (publickey,cut-o", Verdict::Denied),
            (
                "u@h: Permission denied (x).\nReceived disconnect from h port 22:2: bye",
                Verdict::Denied,
            ),
        ] {
            assert_eq!(verdict(text), Some(expected), "{text:?}");
        }
    }

    #[test]
    fn startup_uses_the_local_log_and_preserves_stderr_for_other_failures() {
        let stderr = Failure {
            message: ForeignText::new("remote subsystem failed"),
            ..Failure::default()
        };
        assert!(matches!(
            Startup::classify(stderr.clone(), Some(ForeignText::new("Host key verification failed."))),
            Error::HostKey(failure) if failure.message == "Host key verification failed."
        ));
        assert!(matches!(
            Startup::classify(stderr, Some(ForeignText::new("local process ended"))),
            Error::Connect(failure) if failure.message == "remote subsystem failed"
        ));
    }

    #[test]
    fn a_cut_line_is_dropped() {
        let mut tail = ProcessFailure::default();
        tail.push(&vec![b'x'; crate::process::STDERR_TAIL]);
        tail.push(b"\nlast\x1b[2J\n");
        assert_eq!(tail.failure().message.to_string(), "last\\u{1b}[2J");
    }

    /// `ssh` keeps the first port and the first user it is given, whether by `-p`
    /// and `-l` or by `-o`.
    #[test]
    fn an_extra_option_replaces_neither_the_port_nor_the_user() {
        let command = SshConfig::new("example.invalid")
            .port(2222)
            .user("alice")
            .option("Port", "22")
            .option("User", "mallory")
            .command(SessionTimeout::new(Duration::from_secs(1)).unwrap())
            .unwrap()
            .into_command();
        let args: Vec<_> = command.get_args().collect();
        let at = |wanted: &str| args.iter().position(|arg| *arg == wanted).unwrap();
        assert!(at("-p") < at("Port=22"));
        assert!(at("-l") < at("User=mallory"));
        assert_eq!(args[at("-p") + 1], "2222");
        assert_eq!(args[at("-l") + 1], "alice");
    }

    #[test]
    fn connect_timeout_rounds_up_for_openssh() {
        let cfg = SshConfig::new("example.invalid");
        let timeout = Duration::from_millis(1900);
        let command = cfg
            .command(SessionTimeout::new(timeout).unwrap())
            .unwrap()
            .into_command();
        assert!(command.get_args().any(|arg| arg == "ConnectTimeout=2"));
        assert!(SessionTimeout::new(Duration::ZERO).is_err());
        assert!(SessionTimeout::new(crate::types::MAX_TIMEOUT + timeout).is_err());
    }
}
