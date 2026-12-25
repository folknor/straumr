//! The `ssh` command line, and what its failures mean.
//!
//! Values from the caller cross three parsers on their way: the argument list,
//! the option parser of `ssh`, and its `%` and `${}` expansion. Each value is
//! checked or quoted for all of them.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::SessionTimeout;
use crate::error::{Error, RequiredBy, Result, Setting, SettingFault};
use crate::login::{Login, log_verbose};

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

/// Parent variables inherited by default in isolated mode for every authentication method.
pub const ISOLATED_ENVIRONMENT: &[&str] = &[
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

/// Which configuration files `ssh` reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum SshConfigFile {
    /// No configuration file. Inherits present entries from [`ISOLATED_ENVIRONMENT`]
    /// and `SSH_AUTH_SOCK` with [`Auth::Default`]. Use [`SshConfig::inherit_env`]
    /// for additional trusted variables such as `KRB5CCNAME` or `SHELL`.
    #[default]
    Isolated,
    /// The user's and the system's. These can redirect the connection, change
    /// the name a host key is looked up by, and run commands, so they are
    /// trusted like this program. `ssh` inherits the environment.
    /// See [`SshConfig`] for the required OpenSSH version.
    User,
    /// This one, under the same terms as [`SshConfigFile::User`].
    File(PathBuf),
}

/// A minimum-version option named in a diagnostic on shared standard error.
/// This is a hint only. A jump host or the server can supply that text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RejectedOption {
    /// The command sets `PermitRemoteOpen` even in isolated mode.
    PermitRemoteOpen,
    /// Commands reading configuration files also set `StdinNull`.
    StdinNull,
    /// Login diagnostics use `LogVerbose`.
    LogVerbose,
}

impl RejectedOption {
    /// Minimum OpenSSH release required by this client for the named option.
    pub fn required_version(self) -> &'static str {
        match self {
            Self::PermitRemoteOpen | Self::LogVerbose => "8.5",
            Self::StdinNull => "8.7",
        }
    }
}

/// How to reach a server with the system's `ssh`.
///
/// `ssh` never asks the terminal for anything. Whatever it would ask for and
/// was not given here makes the connection fail.
///
/// Needs OpenSSH 8.5 or later, and 8.7 with an [`SshConfigFile`] other than
/// [`SshConfigFile::Isolated`]. Older clients reject `PermitRemoteOpen`
/// before they can prompt on a terminal. Reading configuration files
/// also requires `StdinNull`. Login failure classification needs the process ID
/// in diagnostic messages, available since 8.7 even in isolated mode.
#[derive(Clone)]
pub struct SshConfig {
    host: String,
    port: Option<u16>,
    user: Option<String>,
    auth: Auth,
    known_hosts: Option<PathBuf>,
    host_key_policy: HostKeyPolicy,
    config: SshConfigFile,
    extra_env: Vec<String>,
    environment: Option<Variables>,
    base: Option<PathBuf>,
    program: Option<PathBuf>,
    askpass: Option<PathBuf>,
    options: Vec<(String, String)>,
}

/// An SSH command template with paths and environment resolved at validation time.
///
/// The template may hold credentials. Its debug output is
/// redacted, and it should be kept only as long as reconnects are needed.
pub struct ValidatedSshConfig(CommandTemplate);

impl fmt::Debug for ValidatedSshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedSshConfig").finish_non_exhaustive()
    }
}

impl ValidatedSshConfig {
    /// Build a fresh command without re-reading the caller's working directory,
    /// environment, or configuration settings.
    pub fn command(&self, connect_timeout: SessionTimeout) -> SshCommand {
        SshCommand {
            template: self.0.clone(),
            connect_timeout,
        }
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
    template: CommandTemplate,
    connect_timeout: SessionTimeout,
}

#[derive(Clone)]
struct CommandTemplate {
    program: ResolvedProgram,
    default_program: bool,
    args: Vec<OsString>,
    environment: Variables,
    askpass: PathBuf,
    answers: Option<(Vec<String>, Secret)>,
    reads_config: bool,
    host_key_policy: HostKeyPolicy,
}

type Variables = Vec<(OsString, OsString)>;

#[derive(Clone)]
struct ResolvedProgram(PathBuf);

fn variable<'a>(vars: &'a Variables, name: &str) -> Option<&'a OsStr> {
    vars.iter()
        .rev()
        .find(|(key, _)| {
            if cfg!(windows) {
                key.as_encoded_bytes().eq_ignore_ascii_case(name.as_bytes())
            } else {
                key == name
            }
        })
        .map(|(_, value)| value.as_os_str())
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

    fn render(self, log_verbose: Option<&str>) -> Command {
        let mut command = Command::new(self.template.program.0);
        if let Some(log_verbose) = log_verbose {
            command.arg("-o").arg(format!("LogVerbose={log_verbose}"));
        }
        connect_timeout_arg(&mut command, self.connect_timeout.get());
        command.args(self.template.args);
        command
            .env_clear()
            .envs(self.template.environment)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("SSH_ASKPASS", self.template.askpass);
        if let Some((prompts, secret)) = self.template.answers {
            for prompt in prompts {
                command.env(prompt, &secret.0);
            }
        }
        crate::process::pipe_stdio(&mut command);
        command
    }

    pub(crate) fn launch(self) -> SshLaunch {
        // A mark holds the program's path, and OpenSSH since 10.0 uses it as part of a
        // format string, so a `%` in it could crash `ssh`. Then nothing may be marked,
        // whatever the caller's configuration says.
        let new_keys = self.template.host_key_policy == HostKeyPolicy::AcceptNew;
        let marking = !self
            .template
            .program
            .0
            .as_os_str()
            .as_encoded_bytes()
            .contains(&b'%');
        let login = Some(Login::new(new_keys, marking, self.template.reads_config));
        let marks = if marking {
            log_verbose(new_keys)
        } else {
            "none".to_owned()
        };
        SshLaunch {
            default_program: self.template.default_program,
            command: self.render(Some(&marks)),
            login,
        }
    }
}

pub(crate) struct SshLaunch {
    pub(crate) command: Command,
    pub(crate) default_program: bool,
    /// Even without marks the reader can collect option hints.
    pub(crate) login: Option<Login>,
}

const DEFAULT_SSH_PORT: u16 = 22;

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
            extra_env: Vec::new(),
            environment: None,
            base: None,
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

    /// The remote user name. An interior backslash is allowed for domain
    /// logins with older clients. OpenSSH 10.3 and later reject it.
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

    /// The `ssh` program to run. On Unix an executable `/usr/bin/ssh` takes
    /// precedence by default. Otherwise the default is the bare name `ssh`.
    /// Bare names are searched only in `PATH` at command preparation.
    /// Missing programs fail with [`Error::InvalidConfig`]. Starting the
    /// resolved executable can still fail with [`Error::Spawn`].
    ///
    /// With a shell script here, a password or passphrase needs
    /// [`SshConfig::askpass`]: shells do not pass on the variable that carries
    /// it. Let it end in `exec ssh "$@"`: an `ssh` that is a child of the script is not
    /// recognised by what it says, and then a login that fails is
    /// [`Error::Connect`]. So it is if the path has a `%`, or is so long that `ssh` cuts
    /// off the mark by which it is recognised. Since OpenSSH 10.0 the path is part of that
    /// mark, which has 127 bytes in all.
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
    /// Options fixed by this configuration are rejected, including `ConnectTimeout`
    /// and `LogVerbose`. Additional `IdentityFile` entries are allowed.
    ///
    /// Which names there are depends on the installed `ssh`. One that it does not know
    /// passes [`SshConfig::validate`] and fails the first connect with
    /// [`Error::Connect`] and the message of `ssh`, before anything is sent.
    ///
    /// Options can run commands, which see the secret of the
    /// built-in askpass, so they must not come from an untrusted source.
    /// `SendEnv`, which could send that secret to the server, and `Include` are
    /// refused together with it. A `ProxyCommand` that does not end when its
    /// input does can outlive a killed `ssh`.
    pub fn option(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.options.push((name.into(), value.into()));
        self
    }

    /// Replace the parent environment for program lookup and inheritance.
    /// Missing names stay absent. The last value wins, ignoring ASCII case
    /// on Windows. Isolated commands still inherit only the selected names.
    /// Trust these values as you would the environment of this process.
    pub fn environment<K: Into<OsString>, V: Into<OsString>>(
        mut self,
        vars: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        self.environment = Some(
            vars.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        );
        self
    }

    /// Resolve relative SSH settings, including explicit program paths, under
    /// this absolute directory. Relative PATH entries still use the process
    /// working directory. Neither the child nor local transfers change directory.
    /// Windows drive-relative paths such as `D:key` are unsupported.
    pub fn base_directory(mut self, path: impl Into<PathBuf>) -> Self {
        self.base = Some(path.into());
        self
    }

    /// Resolve local settings once for subsequent connections. Nothing is run for it, so
    /// the names given to [`SshConfig::option`] are not compared with those that `ssh` knows.
    pub fn validate(&self) -> Result<ValidatedSshConfig> {
        // `ssh -G` would tell, but reads the configuration files like a connect does, and
        // runs every `Match exec` in them. Asked only where there are no such files, the
        // same mistake would be found here or there depending on a setting that has nothing
        // to do with it, at the price of a process and a time limit for it.
        self.template().map(ValidatedSshConfig)
    }

    /// Check the settings and build the command. Its standard streams are
    /// pipes.
    pub fn command(&self, connect_timeout: SessionTimeout) -> Result<SshCommand> {
        Ok(SshCommand {
            template: self.template()?,
            connect_timeout,
        })
    }

    fn template(&self) -> Result<CommandTemplate> {
        check_host(&self.host)?;
        for (index, name) in self.extra_env.iter().enumerate() {
            if name.is_empty()
                || name.as_bytes()[0].is_ascii_digit()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(Error::config(
                    Setting::EnvironmentName(index),
                    SettingFault::InvalidIdentifier,
                ));
            }
        }
        let mut paths = Paths::new(self.base.as_deref())?;
        let isolated = matches!(self.config, SshConfigFile::Isolated);
        let mut args = Vec::new();
        match &self.config {
            SshConfigFile::Isolated => args.extend(["-F", "none"].map(OsString::from)),
            SshConfigFile::User => {}
            SshConfigFile::File(path) => {
                args.extend([
                    OsString::from("-F"),
                    paths.readable(path, Setting::ConfigFile)?.into_os_string(),
                ]);
            }
        }
        // Options in front win, so these hold against everything after them. That
        // goes for `-p` and `-l` too, which an earlier `-o Port` or `-o User`
        // would silently replace.
        let mut fixed = vec!["ConnectTimeout", "LogVerbose"];
        if let Some(port) = self.port {
            fixed.push("Port");
            if port == 0 {
                return Err(Error::config(Setting::Port, SettingFault::OutOfRange));
            }
            args.extend([OsString::from("-p"), OsString::from(port.to_string())]);
        }
        if let Some(user) = &self.user {
            fixed.push("User");
            check_user(user)?;
            args.extend(["-l", user].map(OsString::from));
        }
        let mut set = |name: &'static str, value: &str| {
            if name != "IdentityFile" {
                fixed.push(name);
            }
            args.extend([
                OsString::from("-o"),
                OsString::from(format!("{name}={value}")),
            ]);
        };
        // At this level the server's banner is not shown. That of a jump host
        // is, as its ssh has a level of its own.
        set("LogLevel", "ERROR");
        set("RequestTTY", "no");
        set("ClearAllForwardings", "yes");
        // This minimum-version option is inert with all forwards cleared. Older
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
        if let Some(port) = self
            .port
            .filter(|&port| isolated && port != DEFAULT_SSH_PORT)
        {
            name = format!("[{name}]:{port}");
            set("HostKeyAlias", &name);
        }
        if let Some(path) = &self.known_hosts {
            let path = match self.host_key_policy {
                HostKeyPolicy::Strict => paths.readable(path, Setting::KnownHosts)?,
                HostKeyPolicy::AcceptNew => paths.absolute(path, Setting::KnownHosts)?,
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
                let path = paths.readable(path, Setting::PrivateKey)?;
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
            if fixed.iter().any(|key| name.eq_ignore_ascii_case(key)) {
                return Err(Error::config(
                    Setting::OptionName(index),
                    SettingFault::AlreadySet,
                ));
            }
            args.extend([
                OsString::from("-o"),
                OsString::from(format!("{name}={value}")),
            ]);
        }

        args.extend(["-s", "--", &self.host, "sftp"].map(OsString::from));
        let askpass = self.askpass_program(&mut paths, secret, &prompts, isolated)?;
        let answers = secret
            .filter(|_| self.askpass.is_none())
            .map(|s| (prompts, s.clone()));
        let parent = self.variables()?;
        let program = paths.resolve_program(self.program.as_deref(), variable(&parent, "PATH"))?;
        let environment = if isolated {
            self.isolated_environment(&parent)
        } else {
            parent.into_owned()
        };
        Ok(CommandTemplate {
            program,
            default_program: self.program.is_none(),
            args,
            environment,
            askpass,
            answers,
            reads_config: !isolated,
            host_key_policy: self.host_key_policy,
        })
    }

    /// In isolated mode, also inherit this trusted parent variable when present.
    /// Validation snapshots its value. Variables can control program loading or
    /// expose credentials to subprocesses. Use portable ASCII identifiers.
    pub fn inherit_env(mut self, name: impl Into<String>) -> Self {
        self.extra_env.push(name.into());
        self
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the process snapshot is the default input at preparation"
    )]
    fn variables(&self) -> Result<std::borrow::Cow<'_, Variables>> {
        if let Some(vars) = &self.environment {
            for (index, (key, value)) in vars.iter().enumerate() {
                if key.is_empty()
                    || key.as_encoded_bytes().iter().any(|b| matches!(b, 0 | b'='))
                    || value.as_encoded_bytes().contains(&0)
                {
                    return Err(Error::config(
                        Setting::EnvironmentEntry(index),
                        SettingFault::InvalidEnvironment,
                    ));
                }
            }
            Ok(std::borrow::Cow::Borrowed(vars))
        } else {
            Ok(std::borrow::Cow::Owned(std::env::vars_os().collect()))
        }
    }

    fn isolated_environment(&self, vars: &Variables) -> Variables {
        let agent = matches!(self.auth, Auth::Default).then_some("SSH_AUTH_SOCK");
        ISOLATED_ENVIRONMENT
            .iter()
            .copied()
            .chain(agent)
            .chain(self.extra_env.iter().map(String::as_str))
            .filter_map(|name| variable(vars, name).map(|value| (name.into(), value.to_owned())))
            .collect()
    }

    /// With `force`, `ssh` takes every answer from the askpass program and
    /// never opens the terminal. Other `ssh` processes it starts, such as for
    /// a jump host, inherit that.
    fn askpass_program(
        &self,
        paths: &mut Paths<'_>,
        secret: Option<&Secret>,
        prompts: &[String],
        isolated: bool,
    ) -> Result<PathBuf> {
        let Some(secret) = secret else {
            return Ok(null_device().into());
        };
        if let Some(program) = &self.askpass {
            return paths.absolute(program, Setting::Askpass);
        }
        // The secret, and what its prompt is made of besides the checked host.
        let (kind, asked) = match self.auth {
            Auth::Key { .. } => (Setting::Passphrase, Setting::PrivateKey),
            Auth::Default | Auth::Password(_) => (Setting::Password, Setting::User),
        };
        secret.checked(kind)?;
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
        Ok(printenv.into())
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

fn search_dirs(path: &OsStr) -> impl Iterator<Item = PathBuf> + '_ {
    // Windows skips empty PATH entries. Unix searches the current directory.
    std::env::split_paths(path).filter(|dir| !cfg!(windows) || !dir.as_os_str().is_empty())
}

struct Paths<'a> {
    base: Option<&'a Path>,
    cwd: Option<PathBuf>,
}

impl<'a> Paths<'a> {
    fn new(base: Option<&'a Path>) -> Result<Self> {
        if base.is_some_and(|path| !path.is_absolute()) {
            return Err(Error::config(
                Setting::BaseDirectory,
                SettingFault::RelativePath,
            ));
        }
        Ok(Self { base, cwd: None })
    }

    fn resolve_program(
        &mut self,
        program: Option<&Path>,
        search: Option<&OsStr>,
    ) -> Result<ResolvedProgram> {
        let setting = Setting::Program;
        let program = if let Some(program) = program {
            program
        } else {
            // On Windows a root without a drive depends on the current drive.
            #[cfg(unix)]
            {
                let usual = Path::new("/usr/bin/ssh");
                if executable(usual, setting).is_ok() {
                    return Ok(ResolvedProgram(usual.to_owned()));
                }
            }
            Path::new("ssh")
        };
        if program.as_os_str().is_empty() {
            return Err(Error::config(setting, SettingFault::Empty));
        }
        // Only a bare name is searched for, which `/`, `..` and `name/` are not.
        if program.file_name() != Some(program.as_os_str()) {
            let path = self.absolute(program, setting)?;
            executable(&path, setting)?;
            return Ok(ResolvedProgram(path));
        }
        // One place without it says nothing about the next, so the reasons of
        // the single places are not reported.
        let found = |search_path: &OsStr| {
            search_dirs(search_path).find_map(|dir| {
                let mut candidate = self.resolve(&dir.join(program), setting, None).ok()?;
                if cfg!(windows) && candidate.extension().is_none() {
                    candidate.set_extension("exe");
                }
                executable(&candidate, setting).ok().map(|()| candidate)
            })
        };
        search
            .and_then(found)
            .map(ResolvedProgram)
            .ok_or_else(|| Error::config(setting, SettingFault::ProgramNotFound))
    }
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

/// Enforce the shell syntax restrictions even with older ssh clients.
fn check_user(user: &str) -> Result<()> {
    let bad = |c: char| c.is_control() || "'`\";&<>|(){}$*?[]".contains(c);
    if user.is_empty() {
        return Err(Error::config(Setting::User, SettingFault::Empty));
    }
    if user.starts_with('-') || user.ends_with('\\') || user.contains(bad) || user.contains(" -") {
        return Err(Error::config(Setting::User, SettingFault::UnsafeText));
    }
    Ok(())
}

impl Paths<'_> {
    /// An absolute path cannot start with `-` or `~`, or be the word `none`.
    fn absolute(&mut self, path: &Path, setting: Setting) -> Result<PathBuf> {
        self.resolve(path, setting, self.base)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "capture the working directory once for relative settings and PATH"
    )]
    fn resolve(&mut self, path: &Path, setting: Setting, base: Option<&Path>) -> Result<PathBuf> {
        let joined;
        let path = if path.is_absolute() || path.as_os_str().is_empty() {
            path
        } else {
            #[cfg(windows)]
            if matches!(
                path.components().next(),
                Some(std::path::Component::Prefix(_))
            ) {
                return Err(Error::config(setting, SettingFault::RelativePath));
            }
            let dir = if let Some(base) = base {
                base
            } else {
                match &mut self.cwd {
                    Some(dir) => dir.as_path(),
                    slot @ None => slot
                        .insert(std::env::current_dir().map_err(|e| Error::unresolved(setting, e))?)
                        .as_path(),
                }
            };
            joined = dir.join(path);
            &joined
        };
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
    fn readable(&mut self, path: &Path, setting: Setting) -> Result<PathBuf> {
        let path = self.absolute(path, setting)?;
        let unreadable = |source| Error::unreadable(setting, source);
        // Opening something like a named pipe could block.
        if !path.metadata().map_err(unreadable)?.is_file() {
            return Err(Error::config(setting, SettingFault::NotAFile));
        }
        crate::local::open_regular(&path, std::fs::OpenOptions::new().read(true))
            .map_err(unreadable)?;
        Ok(path)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_search_entries_follow_the_platform() {
        let path = std::env::join_paths(["a", "", "b", ""]).unwrap();
        let dirs: Vec<_> = search_dirs(&path).collect();
        if cfg!(windows) {
            assert_eq!(dirs, ["a", "b"].map(PathBuf::from));
        } else {
            assert_eq!(dirs, ["a", "", "b", ""].map(PathBuf::from));
        }
    }

    #[test]
    fn empty_path_uses_the_preparation_directory_only_on_unix() {
        let exe = std::env::current_exe().unwrap();
        let mut paths = Paths {
            base: None,
            cwd: Some(exe.parent().unwrap().to_owned()),
        };
        let name = Path::new(exe.file_name().unwrap());
        assert!(paths.resolve_program(Some(name), None).is_err());
        let found = paths.resolve_program(Some(name), Some(OsStr::new("")));
        if cfg!(windows) {
            assert!(found.is_err());
        } else {
            assert_eq!(found.unwrap().0, exe);
        }
    }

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
        for user in [
            "a*",
            "a?",
            "[a",
            "a]",
            "a -b",
            "",
            "-oProxyCommand=x",
            "a;b",
            "$(x)",
            "a`b`",
            "a\nb",
            "a\\",
        ] {
            assert!(check_user(user).is_err(), "{user:?}");
        }
    }

    #[test]
    fn preparation_uses_only_the_supplied_environment() {
        let exe = std::env::current_exe().unwrap();
        let parent = exe.parent().unwrap();
        let name = exe.file_name().unwrap();
        let timeout = SessionTimeout::new(Duration::from_secs(1)).unwrap();
        let config = SshConfig::new("h")
            .program(name)
            .environment([
                ("PATH", OsString::new()),
                (
                    if cfg!(windows) { "Path" } else { "PATH" },
                    parent.as_os_str().to_owned(),
                ),
                ("SSH_AUTH_SOCK", "agent".into()),
                ("SSH_ASKPASS_REQUIRE", "never".into()),
                ("EXTRA", "one".into()),
                ("some.name", "hidden".into()),
            ])
            .inherit_env("EXTRA");
        for (auth, agent) in [
            (Auth::Default, true),
            (
                Auth::Key {
                    path: exe.clone(),
                    passphrase: None,
                },
                false,
            ),
            (Auth::Password("private".into()), false),
        ] {
            let config = config.clone().user("alice").auth(auth).askpass(&exe);
            for prepared in [
                config.command(timeout).unwrap(),
                config.validate().unwrap().command(timeout),
            ] {
                let command = prepared.into_command();
                assert_eq!(Path::new(command.get_program()), exe);
                let has = |key: &str, value: &str| {
                    command
                        .get_envs()
                        .any(|(k, v)| k == key && v == Some(value.as_ref()))
                };
                assert_eq!(has("SSH_AUTH_SOCK", "agent"), agent);
                assert!(has("EXTRA", "one"));
                assert!(!has("some.name", "hidden"));
                assert!(has("SSH_ASKPASS_REQUIRE", "force"));
                assert!(!command.get_envs().any(|(k, _)| k == "HOME"));
            }
        }
        let user = config
            .config_file(SshConfigFile::User)
            .command(timeout)
            .unwrap()
            .into_command();
        assert!(user.get_envs().any(|(k, _)| k == "some.name"));
        assert!(!user.get_envs().any(|(k, _)| k == "HOME"));
        let explicit = SshConfig::new("h")
            .base_directory(parent)
            .program(Path::new(".").join(name))
            .environment([("OTHER", "value")]);
        assert_eq!(
            Path::new(
                explicit
                    .command(timeout)
                    .unwrap()
                    .into_command()
                    .get_program()
            ),
            exe
        );
        let missing = explicit.program(name);
        for err in [
            missing.validate().unwrap_err(),
            missing.command(timeout).unwrap_err(),
            crate::Sftp::connect(&missing).unwrap_err(),
        ] {
            assert!(
                matches!(err, Error::InvalidConfig(e) if e.setting() == Setting::Program
                && e.fault() == SettingFault::ProgramNotFound)
            );
        }
    }

    #[test]
    fn invalid_snapshots_are_rejected_without_printing_the_entry() {
        for entry in [("", "sentinel"), ("a=b", "sentinel"), ("sentinel", "a\0b")] {
            let config = SshConfig::new("h").environment([entry]);
            let error = config.validate().unwrap_err();
            assert!(!format!("{config:?} {error:?} {error}").contains("sentinel"));
            assert!(matches!(error, Error::InvalidConfig(e)
                if e.fault() == SettingFault::InvalidEnvironment));
        }
    }

    #[cfg(windows)]
    #[test]
    fn rooted_settings_keep_the_base_drive_or_share() {
        for base in [r"C:\keys", r"\\server\share\keys"] {
            let base = Path::new(base);
            let mut paths = Paths::new(Some(base)).unwrap();
            let rooted = Path::new(r"\key");
            assert_eq!(
                paths.absolute(rooted, Setting::PrivateKey).unwrap(),
                base.join(rooted)
            );
            assert!(
                paths
                    .absolute(Path::new("D:key"), Setting::PrivateKey)
                    .is_err()
            );
        }
    }

    #[test]
    fn invalid_environment_names_are_rejected_before_lookup() {
        for name in ["", "1PATH", "A=B", "A\0B"] {
            let config = SshConfig::new("host").inherit_env(name);
            assert!(matches!(config.validate(), Err(Error::InvalidConfig(_))));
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
        // Connecting runs the same checks as validation.
        let error = Sftp::connect(&config().program(PASTED)).unwrap_err();
        assert!(
            matches!(&error, Error::InvalidConfig(e) if e.setting() == Setting::Program
            && e.fault() == Fault::Unreadable),
            "{error}"
        );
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
    fn marks_come_first_and_only_where_the_program_can_have_them() {
        let timeout = SessionTimeout::new(Duration::from_secs(1)).unwrap();
        let scratch = straumr_test_support::Scratch::new("sftp-marks");
        for (name, policy, marked) in [
            ("ordinary", HostKeyPolicy::Strict, Some(false)),
            ("accept", HostKeyPolicy::AcceptNew, Some(true)),
            ("100%s", HostKeyPolicy::Strict, None),
        ] {
            let directory = scratch.path().join(name);
            std::fs::create_dir(&directory).unwrap();
            let file = directory.join(if cfg!(windows) { "ssh.exe" } else { "ssh" });
            std::fs::write(&file, b"fixture").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            let launch = SshConfig::new("example.invalid")
                .program("ssh")
                .environment([("PATH", directory)])
                .host_key_policy(policy)
                .command(timeout)
                .unwrap()
                .launch();
            assert_eq!(
                launch.login.unwrap().marks != crate::LoginMarks::Disabled,
                marked.is_some()
            );
            let first = launch
                .command
                .get_args()
                .find_map(|arg| arg.to_str()?.strip_prefix("LogVerbose="))
                .unwrap();
            assert_eq!(first, marked.map_or("none".to_owned(), log_verbose));
        }
    }

    #[cfg(windows)]
    #[test]
    fn default_search_has_no_drive_relative_prefix() {
        let mut paths = Paths::new(None).unwrap();
        assert!(
            matches!(paths.resolve_program(None, None), Err(Error::InvalidConfig(error))
            if error.fault() == SettingFault::ProgramNotFound)
        );
    }

    #[test]
    fn fixed_options_are_rejected_case_insensitively() {
        let timeout = SessionTimeout::new(Duration::from_secs(1)).unwrap();
        for name in ["port", "USER", "BatchMode", "ConnectTimeout", "LogVerbose"] {
            let error = SshConfig::new("example.invalid")
                .port(2222)
                .user("alice")
                .option(name, "ignored")
                .command(timeout)
                .unwrap_err();
            assert!(matches!(error, Error::InvalidConfig(e)
                if e.fault() == SettingFault::AlreadySet));
        }
        SshConfig::new("h")
            .program(std::env::current_exe().unwrap())
            .option("IdentityFile", "first")
            .option("IdentityFile", "second")
            .command(timeout)
            .unwrap();
    }

    #[test]
    fn connect_timeout_rounds_up_for_openssh() {
        let cfg = SshConfig::new("example.invalid").program(std::env::current_exe().unwrap());
        let timeout = Duration::from_millis(1900);
        let command = cfg
            .command(SessionTimeout::new(timeout).unwrap())
            .unwrap()
            .into_command();
        assert!(command.get_args().any(|arg| arg == "ConnectTimeout=2"));
        assert!(SessionTimeout::new(Duration::ZERO).is_err());
        assert!(SessionTimeout::new(crate::limits::MAX_TIMEOUT + timeout).is_err());
    }
}
