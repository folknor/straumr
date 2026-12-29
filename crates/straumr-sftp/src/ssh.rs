//! The `ssh` command line, and what its failures mean.
//!
//! Values from the caller cross three parsers on their way: the argument list,
//! the option parser of `ssh`, and its `%` and `${}` expansion. Each value is
//! checked or quoted for all of them.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use straumr_crypto::Zeroizing;

use crate::SessionTimeout;
use crate::error::{Error, RequiredBy, Result, Setting, SettingFault};
use crate::login::{Login, log_verbose};

/// A password or a passphrase. Its `Debug` output hides the value, and dropping it overwrites
/// the value with zeros. That does not reach the copies in the environment that each `ssh` is
/// started with: `ssh` asks this program for the answer, which finds it there.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Wrap a secret.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// OpenSSH readpass.c ssh_askpass reads one line of at most 1023 bytes and drops the rest without
    /// a word, so anything longer would be sent wrong.
    fn checked(&self, setting: Setting) -> Result<&str> {
        use crate::limits::SECRET_BYTES;
        let fault = if self.0.is_empty() {
            SettingFault::Empty
        } else if self.0.len() > SECRET_BYTES {
            SettingFault::TooLong { max: SECRET_BYTES }
        } else if self.0.contains(['\r', '\n', '\0']) {
            SettingFault::LineBreakOrNul
        } else {
            return Ok(&self.0);
        };
        Err(Error::config(setting, fault))
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self::new(value)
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
#[derive(Clone, Default)]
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
    /// Accept and record it. When the server offers a plain key, one that differs from
    /// that recorded for this host and port is still refused. On a port other than 22 with no key of its own,
    /// one that differs from that of the bare host can be taken as new, as `ssh`
    /// does it. Without an explicit file, OpenSSH uses its configured user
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
#[derive(Clone, Default, PartialEq, Eq)]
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

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Default => "Default",
            Self::Password(_) => "Password(..)",
            Self::Key { .. } => "Key(..)",
        })
    }
}

impl std::fmt::Debug for SshConfigFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Isolated => "Isolated",
            Self::User => "User",
            Self::File(_) => "File(..)",
        })
    }
}

#[test]
fn standalone_settings_hide_paths() {
    let key = Auth::Key {
        path: "secret-path".into(),
        passphrase: None,
    };
    let file = SshConfigFile::File("secret-path".into());
    assert!(!format!("{key:?}{key:#?}{file:?}{file:#?}").contains("secret-path"));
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
                command.env(prompt, secret.0.as_str());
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

    /// The remote user name. An interior backslash, as in `DOMAIN\user`, works only
    /// with older clients: OpenSSH 10.6 and later refuse it on their command line, and the
    /// connect fails with [`Error::Connect`]. With those, leave this unset and put
    /// the name as a literal `User` in an [`SshConfigFile`], with [`Auth::Default`]
    /// or [`Auth::Key`]. [`Auth::Password`] needs a name here, so a password login
    /// under such a name is not possible with them.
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
    /// The rules of `ssh` apply. On a port other than 22 it looks for `[host]:port`.
    /// If it finds no key there, one recorded for the bare host counts as well, so
    /// whoever holds that key can also answer on every port without an entry of its
    /// own. When the server offers a plain key, a different one recorded for the port
    /// prevents that. A certificate authority of the bare host can apply even
    /// when the port has a key of its own.
    ///
    /// From OpenSSH 10.7 on, a key marked `@revoked` for the bare host is refused on
    /// every port. Older versions accept it where the port has an entry for it,
    /// and [`HostKeyPolicy::AcceptNew`] can record it for a port that has none. For those, revoke
    /// it for each port too, or with a pattern that covers them.
    ///
    /// Where different people run the services of one host, keep its ports apart with
    /// `.option("HostKeyAlias", "[host]:port")`. That name then takes the place of the
    /// host where keys are looked up and certificates are checked, so revoke a key under it
    /// too. Checks of the server's address, if an option turns them on, are apart from this.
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
    /// with this set, the secret in [`Auth`] is not passed on. When a secret
    /// is configured, preparation checks that the helper is a regular file
    /// and, on Unix, checks execute permission.
    ///
    /// The built-in way is `printenv`: `ssh` gets the secret in an environment
    /// variable named exactly like the expected prompt, so no other question
    /// is answered. The prompt for a password names the host as `ssh` sees it. Where
    /// options such as `CanonicalizeHostname`, or an address in an unusual notation,
    /// leave that open, validation asks for a program here
    /// ([`RequiredBy::UnforeseenPrompt`]). It writes nothing to disk, but the secret stays in the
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
        let mut asker = None;
        let secret = match &self.auth {
            Auth::Default => None,
            Auth::Password(secret) => {
                set("PreferredAuthentications", "password");
                set("NumberOfPasswordPrompts", "1");
                let Some(user) = &self.user else {
                    return Err(required(Setting::User, RequiredBy::Password));
                };
                asker = Some(user);
                Some(secret)
            }
            Auth::Key { path, passphrase } => {
                let path = paths.readable(path, Setting::PrivateKey)?;
                set("PreferredAuthentications", "publickey");
                set("IdentitiesOnly", "yes");
                set("IdentityAgent", "none");
                set("NumberOfPasswordPrompts", "1");
                set("IdentityFile", &quote(&path, Setting::PrivateKey)?);
                if passphrase.is_some() && self.askpass.is_none() {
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
        let askpass = self.askpass_program(&mut paths, secret, asker, &mut prompts, isolated)?;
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
    ///
    /// The question for the password of `asker` is added to `prompts` only if the built-in
    /// askpass has to know it.
    fn askpass_program(
        &self,
        paths: &mut Paths<'_>,
        secret: Option<&Secret>,
        asker: Option<&String>,
        prompts: &mut Vec<String>,
        isolated: bool,
    ) -> Result<PathBuf> {
        let Some(secret) = secret else {
            return Ok(null_device().into());
        };
        if let Some(program) = &self.askpass {
            let path = paths.absolute(program, Setting::Askpass)?;
            executable(&path, Setting::Askpass)?;
            return Ok(path);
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
        if let Some(user) = asker {
            let host = asked_host(&self.host, &self.options).map_err(needed)?;
            prompts.push(format!("{user}@{host}'s password: "));
        }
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

/// The host in the question for a password: OpenSSH sshconnect2.c userauth_passwd has the
/// alias or else the host, which main in ssh.c has replaced, lowercased and made canonical.
///
/// This covers what is ordinary. What is known to depend on more, such as expansion, is
/// refused, since the login could fail with a password that is right. It does not foresee an IPv6
/// address that `ssh` leaves as it was written, since `AddressFamily` excludes it.
fn asked_host(host: &str, options: &[(String, String)]) -> std::result::Result<String, RequiredBy> {
    // `ssh` keeps the first of several.
    let option = |wanted: &str| {
        options
            .iter()
            .enumerate()
            .find(|(_, (name, _))| name.eq_ignore_ascii_case(wanted))
            .map(|(index, (_, value))| (Setting::OptionValue(index), value.as_str()))
    };
    // The option parser takes such a value as it stands.
    let literal = |value: &str, others: &[u8]| {
        !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || others.contains(&b))
    };
    let unforeseen = |setting| Err(RequiredBy::UnforeseenPrompt(setting));
    if let Some((setting, alias)) = option("HostKeyAlias") {
        if !literal(alias, b"._-[]:%") {
            return unforeseen(setting);
        }
        return Ok(alias.to_ascii_lowercase());
    }
    if let Some((setting, value)) = option("CanonicalizeHostname")
        && !["no", "false"]
            .iter()
            .any(|no| value.eq_ignore_ascii_case(no))
    {
        return unforeseen(setting);
    }
    let (setting, host) = match option("HostName") {
        // A `%` is expanded there.
        Some((setting, value)) if !literal(value, b"._-:") => return unforeseen(setting),
        Some(replaced) => replaced,
        None => (Setting::Host, host),
    };
    if !host.contains(':') {
        // `ssh` also takes the short, octal and hexadecimal forms for addresses.
        let number = |part: &str| {
            let hex = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"));
            match hex {
                Some(digits) => !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()),
                None => !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
            }
        };
        if host.parse::<Ipv4Addr>().is_err()
            && host.split('.').count() <= 4
            && host.split('.').all(number)
        {
            return unforeseen(setting);
        }
        return Ok(host.to_ascii_lowercase());
    }
    let (address, scope) = match host.split_once('%') {
        Some((address, scope)) => (address, Some(scope)),
        None => (host, None),
    };
    let Ok(address) = address.parse::<Ipv6Addr>() else {
        return unforeseen(setting);
    };
    // Systems print an address with an IPv4 one at its end differently, and give the name
    // of an interface for its number.
    let segments = address.segments();
    let compatible = segments[..6] == [0; 6] && segments[6] != 0;
    let numbered = scope.is_some_and(|scope| scope.bytes().all(|b| b.is_ascii_digit()));
    if compatible || numbered {
        return unforeseen(setting);
    }
    Ok(match scope {
        Some(scope) => format!("{address}%{}", scope.to_ascii_lowercase()),
        None => address.to_string(),
    })
}

/// Mirrors OpenSSH sshconnect2.c load_identity_file, including the older byte cut.
fn passphrase_prompts(path: &Path) -> Result<Vec<String>> {
    let path = text(path, Setting::PrivateKey)?;
    let legacy = path
        .get(..path.len().min(crate::limits::PROMPT_BYTES))
        .ok_or_else(|| Error::config(Setting::PrivateKey, SettingFault::CutByPrompt))?;
    let prompt = |name: &str| format!("Enter passphrase for key '{name}': ");
    let mut prompts = vec![prompt(legacy)];
    if legacy != path {
        prompts.push(prompt(path));
    }
    Ok(prompts)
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
        // An execute bit for somebody else does not make this a PATH hit.
        // Where the kernel lacks effective-ID checks, keep the mode check.
        #[cfg(not(any(
            target_os = "android",
            target_os = "espidf",
            target_os = "horizon",
            target_os = "vita"
        )))]
        {
            use rustix::fs::{Access, AtFlags, CWD, accessat};
            if let Err(rustix::io::Errno::ACCESS) =
                accessat(CWD, path, Access::EXEC_OK, AtFlags::EACCESS)
            {
                return Err(Error::config(setting, SettingFault::NotExecutable));
            }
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
        host.len() <= crate::limits::HOST_BYTES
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
        match crate::local::open_regular(&path, std::fs::OpenOptions::new().read(true)) {
            Ok(Some(_)) => Ok(path),
            Ok(None) => Err(Error::config(setting, SettingFault::NotAFile)),
            Err(source) => Err(unreadable(source)),
        }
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
mod tests;
