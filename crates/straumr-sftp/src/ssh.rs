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

use straumr_base::wipe::Zeroizing;

use crate::local::{Anchor, LocalPath, bind};
use crate::settings::{InvalidConfig, RequiredBy, SessionTimeout, Setting, SettingFault};
use login::{ConfigSource, Marking, Plan};
pub use login::{LoginEvidence, LoginGap, LoginMarks};
pub use rejected::RejectedOption;
use rejected::TIMEOUT;

pub(crate) mod login;
mod rejected;

/// Which program the driver tried to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramChoice {
    /// Default SSH command.
    DefaultSsh,
    /// Explicit program or custom command.
    Configured,
}

/// A password or a passphrase. Its `Debug` output hides the value, and dropping it overwrites
/// the value with zeros. That does not reach the copies in the environment that each `ssh` is
/// started with: `ssh` asks this program for the answer, which finds it there.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Check a password before storing it in a configuration.
    pub fn password(value: impl Into<String>) -> Result<Self, InvalidConfig> {
        Self::checked(value, Setting::Password)
    }

    /// Check a private key passphrase before storing it in a configuration.
    pub fn passphrase(value: impl Into<String>) -> Result<Self, InvalidConfig> {
        Self::checked(value, Setting::Passphrase)
    }

    /// OpenSSH readpass.c ssh_askpass reads one line of at most 1023 bytes and drops the rest without
    /// a word, so anything longer would be sent wrong.
    fn checked(value: impl Into<String>, setting: Setting) -> Result<Self, InvalidConfig> {
        let secret = Self(Zeroizing::new(value.into()));
        use crate::limits::SECRET_BYTES;
        let fault = if secret.0.is_empty() {
            SettingFault::Empty
        } else if secret.0.len() > SECRET_BYTES {
            SettingFault::TooLong {
                max: crate::model::ByteCount::new(SECRET_BYTES as u64),
            }
        } else if secret.0.contains(['\r', '\n', '\0']) {
            SettingFault::LineBreakOrNul
        } else {
            return Ok(secret);
        };
        Err(InvalidConfig::new(setting, fault))
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// How to answer a password or key passphrase prompt.
#[derive(Clone)]
pub enum AnswerSource {
    /// The built-in helper reads a prompt-named variable from the child
    /// environment. Other variable names are also visible to printenv.
    /// Requires isolated configuration on Unix. Copies in the child environment
    /// can be read by the same user and root while the connection lasts.
    BuiltIn(Secret),
    /// Run this executable with the prompt as its argument. SSH reads one line
    /// from its output. The helper is responsible for obtaining the secret.
    Helper(PathBuf),
}

impl From<Secret> for AnswerSource {
    fn from(value: Secret) -> Self {
        Self::BuiltIn(value)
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
    Password(User, AnswerSource),
    /// Use public-key authentication without the agent. The named key is
    /// supplied before any additional IdentityFile options. Those options
    /// and the selected SSH configuration may add other identities.
    Key {
        /// The private key file.
        path: PathBuf,
        /// The passphrase, if the key is encrypted.
        passphrase: Option<AnswerSource>,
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
            Self::Password(..) => "Password(..)",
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
    host: Host,
    port: Option<crate::settings::Port>,
    user: Option<User>,
    auth: Auth,
    known_hosts: Option<PathBuf>,
    host_key_policy: HostKeyPolicy,
    config: SshConfigFile,
    extra_env: Vec<Inherited>,
    environment: Option<Variables>,
    base: Option<PathBuf>,
    working_directory: Option<PathBuf>,
    program: Option<PathBuf>,
    options: Vec<(OptionName, String)>,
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
    command.arg("-o").arg(format!("{TIMEOUT}={seconds}"));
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
    working_directory: Option<PathBuf>,
    program: ResolvedProgram,
    program_choice: crate::ssh::ProgramChoice,
    args: Vec<OsString>,
    environment: Variables,
    askpass: PromptPlan,
    config: ConfigSource,
    host_key_policy: HostKeyPolicy,
}

// Validation retains the original order and indices. Some directives
// accumulate and others take their first value, unlike the environment.
#[derive(Clone)]
struct OptionName(String);
impl OptionName {
    fn matches(&self, name: &str) -> bool {
        crate::ssh::rejected::same(&self.0, name)
    }
    fn leaks(&self) -> bool {
        self.matches("SendEnv") || self.matches("Include")
    }
    fn accumulates(name: &str) -> bool {
        crate::ssh::rejected::same(name, "IdentityFile")
    }
}
#[derive(Clone, Copy)]
struct Options<'a>(&'a [(OptionName, String)]);
impl<'a> Options<'a> {
    fn first(self, wanted: &str) -> Option<(Setting, &'a str)> {
        self.0
            .iter()
            .enumerate()
            .find(|(_, (name, _))| name.matches(wanted))
            .map(|(index, (_, value))| {
                (
                    Setting::OptionValue(crate::model::OptionIndex::new(index)),
                    value.as_str(),
                )
            })
    }
}

#[derive(Clone)]
struct Inherited(String);
/// A user name accepted on the ssh command line.
#[derive(Clone)]
pub struct User(String);
impl User {
    /// Check the user name before selecting authentication.
    pub fn new(user: impl AsRef<str>) -> Result<Self, InvalidConfig> {
        check_user(user.as_ref())
    }
}
impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("User(..)")
    }
}
fn environment_key(key: &OsStr) -> std::borrow::Cow<'_, OsStr> {
    let mut key = std::borrow::Cow::Borrowed(key);
    if cfg!(windows) {
        key.to_mut().make_ascii_uppercase();
    }
    key
}
#[derive(Clone)]
struct Variables(Vec<(OsString, OsString)>);

#[derive(Clone)]
struct ResolvedProgram(LocalPath);

impl Variables {
    fn checked(
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<Self, InvalidConfig> {
        let mut unique = std::collections::BTreeMap::new();
        for (index, (key, value)) in vars.into_iter().enumerate() {
            if key.is_empty()
                || key.as_encoded_bytes().iter().any(|b| matches!(b, 0 | b'='))
                || value.as_encoded_bytes().contains(&0)
            {
                return Err(InvalidConfig::new(
                    Setting::EnvironmentEntry(crate::model::EnvironmentIndex::new(index)),
                    SettingFault::InvalidEnvironment,
                ));
            }
            let identity = environment_key(&key).into_owned();
            if identity != "SSH_ASKPASS" && identity != "SSH_ASKPASS_REQUIRE" {
                unique.insert(identity, (key, value));
            }
        }
        Ok(Variables(unique.into_values().collect()))
    }

    fn get(&self, name: &str) -> Option<&OsStr> {
        let name = environment_key(OsStr::new(name));
        self.0
            .iter()
            .rev()
            .find(|(key, _)| environment_key(key) == name)
            .map(|(_, value)| value.as_os_str())
    }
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
        let mut command = Command::new(self.template.program.0.as_ref());
        if let Some(directory) = self.template.working_directory {
            command.current_dir(directory);
        }
        if let Some(log_verbose) = log_verbose {
            command.arg("-o").arg(format!(
                "{}={log_verbose}",
                RejectedOption::LogVerbose.name()
            ));
        }
        connect_timeout_arg(&mut command, self.connect_timeout.get());
        command.args(self.template.args);
        command
            .env_clear()
            .envs(self.template.environment.0)
            .env("SSH_ASKPASS_REQUIRE", "force");
        self.template.askpass.render(&mut command);
        if log_verbose.is_none() {
            pipe_stdio(&mut command);
        }
        command
    }

    pub(crate) fn launch(self) -> SshLaunch {
        // A mark holds the program's path, and OpenSSH since 10.0 uses it as part of a
        // format string, so a `%` in it could crash `ssh`. Then nothing may be marked,
        // whatever the caller's configuration says.
        let keys = self.template.host_key_policy;
        let marking = if self
            .template
            .program
            .0
            .as_ref()
            .as_os_str()
            .as_encoded_bytes()
            .contains(&b'%')
        {
            Marking::Disabled
        } else {
            Marking::Enabled
        };
        let login = Plan {
            keys,
            marking,
            config: self.template.config,
        };
        let marks = login.log_verbose();
        SshLaunch {
            program_choice: self.template.program_choice,
            command: self.render(Some(&marks)),
            login,
        }
    }
}

/// The far ends of all three are what the drivers work with.
pub(crate) fn pipe_stdio(command: &mut Command) {
    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
}

pub(crate) struct SshLaunch {
    pub(crate) command: Command,
    pub(crate) program_choice: crate::ssh::ProgramChoice,
    /// Even without marks the reader can collect option hints.
    pub(crate) login: Plan,
}

impl SshConfig {
    /// Connect to `host`: a DNS name, an address, or an alias from the
    /// configuration file.
    pub fn new(host: impl AsRef<str>) -> Result<Self, InvalidConfig> {
        Ok(Self {
            host: check_host(host.as_ref())?,
            port: None,
            user: None,
            auth: Auth::Default,
            known_hosts: None,
            host_key_policy: HostKeyPolicy::Strict,
            config: SshConfigFile::Isolated,
            extra_env: Vec::new(),
            environment: None,
            base: None,
            working_directory: None,
            program: None,
            options: Vec::new(),
        })
    }

    /// The port, instead of 22 or the configured one.
    pub fn port(mut self, port: crate::settings::Port) -> Self {
        self.port = Some(port);
        self
    }

    /// The remote user name. An interior backslash, as in `DOMAIN\user`, works only
    /// with older clients: OpenSSH 10.6 and later refuse it on their command line, and the
    /// connect fails with [`Error::Connect`](crate::Error::Connect). With those, leave this unset and put
    /// the name as a literal `User` in an [`SshConfigFile`], with [`Auth::Default`]
    /// or [`Auth::Key`]. [`Auth::Password`] takes a checked name, so a password login
    /// under such a name is not possible with them.
    pub fn user(mut self, user: impl AsRef<str>) -> Result<Self, InvalidConfig> {
        let user = User::new(user)?;
        match &mut self.auth {
            Auth::Password(name, _) => *name = user,
            Auth::Default | Auth::Key { .. } => self.user = Some(user),
        }
        Ok(self)
    }

    /// The selected remote user, if explicit.
    pub fn remote_user(&self) -> Option<&User> {
        match &self.auth {
            Auth::Password(name, _) => Some(name),
            Auth::Default | Auth::Key { .. } => self.user.as_ref(),
        }
    }
    /// How to log in. Password authentication supplies its own user.
    pub fn auth(mut self, auth: Auth) -> Self {
        self.user = match auth {
            Auth::Password(..) => None,
            Auth::Default | Auth::Key { .. } => self.remote_user().cloned(),
        };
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
    ///
    /// With AcceptNew an absent file needs an existing parent. Preparation
    /// creates nothing and cannot guarantee that ssh will persist a key.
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
    /// Missing programs fail with [`Error::InvalidConfig`](crate::Error::InvalidConfig). Starting the
    /// resolved executable can still fail with [`Error::Spawn`](crate::Error::Spawn).
    ///
    /// With a shell script here, a password or passphrase needs
    /// [`AnswerSource::Helper`]: shells do not pass on the variable that carries
    /// it. Let it end in `exec ssh "$@"`: an `ssh` that is a child of the script is not
    /// recognised by what it says, and then a login that fails is
    /// [`Error::Connect`](crate::Error::Connect). So it is if the path has a `%`, or is so long that `ssh` cuts
    /// off the mark by which it is recognised. Since OpenSSH 10.0 the path is part of that
    /// mark, which has 127 bytes in all.
    pub fn program(mut self, path: impl Into<PathBuf>) -> Self {
        self.program = Some(path.into());
        self
    }

    /// Add `-o name=value`.
    ///
    /// Options fixed by this configuration are rejected, including `ConnectTimeout`
    /// and `LogVerbose`. Additional `IdentityFile` entries are allowed.
    ///
    /// Which names there are depends on the installed `ssh`. One that it does not know
    /// passes [`SshConfig::validate`] and fails the first connect with
    /// [`Error::Connect`](crate::Error::Connect) and the message of `ssh`, before anything is sent.
    ///
    /// Options can run commands, which see the secret of the
    /// built-in askpass, so they must not come from an untrusted source.
    /// `SendEnv`, which could send that secret to the server, and `Include` are
    /// refused together with it. A `ProxyCommand` that does not end when its
    /// input does can outlive a killed `ssh`.
    pub fn option(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, InvalidConfig> {
        let (name, value) = (name.into(), value.into());
        let index = crate::model::OptionIndex::new(self.options.len());
        if name.is_empty() {
            return Err(InvalidConfig::new(
                Setting::OptionName(index),
                SettingFault::Empty,
            ));
        }
        if !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(InvalidConfig::new(
                Setting::OptionName(index),
                SettingFault::NotAlphanumeric,
            ));
        }
        if value.contains(['\r', '\n', '\0']) {
            return Err(InvalidConfig::new(
                Setting::OptionValue(index),
                SettingFault::LineBreakOrNul,
            ));
        }
        self.options.push((OptionName(name), value));
        Ok(self)
    }

    /// Replace the parent environment for program lookup and inheritance.
    /// Missing names stay absent. The last value wins, ignoring ASCII case
    /// on Windows. Isolated commands still inherit only the selected names.
    /// The launch always replaces SSH_ASKPASS and SSH_ASKPASS_REQUIRE.
    /// Trust these values as you would the environment of this process.
    pub fn environment<K: Into<OsString>, V: Into<OsString>>(
        mut self,
        vars: impl IntoIterator<Item = (K, V)>,
    ) -> Result<Self, InvalidConfig> {
        self.environment = Some(Variables::checked(
            vars.into_iter().map(|(k, v)| (k.into(), v.into())),
        )?);
        Ok(self)
    }

    /// Resolve relative SSH settings, including explicit program paths, under
    /// this absolute directory. Relative PATH entries use the child working
    /// directory. This setting does not change it or affect local transfers.
    /// Windows drive-relative paths such as `D:key` are unsupported.
    pub fn base_directory(mut self, path: impl Into<PathBuf>) -> Self {
        self.base = Some(path.into());
        self
    }

    /// Use an absolute directory for the child and relative PATH entries.
    /// This also anchors relative settings unless base_directory takes precedence.
    pub fn working_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.working_directory = Some(directory.into());
        self
    }

    /// Resolve local settings once for subsequent connections. Nothing is run for it, so
    /// the names given to [`SshConfig::option`] are not compared with those that `ssh` knows.
    pub fn validate(&self) -> Result<ValidatedSshConfig, InvalidConfig> {
        // `ssh -G` would tell, but reads the configuration files like a connect does, and
        // runs every `Match exec` in them. Asked only where there are no such files, the
        // same mistake would be found here or there depending on a setting that has nothing
        // to do with it, at the price of a process and a time limit for it.
        self.template().map(ValidatedSshConfig)
    }

    /// Check the settings and build the command. Its standard streams are
    /// pipes.
    pub fn command(&self, connect_timeout: SessionTimeout) -> Result<SshCommand, InvalidConfig> {
        Ok(SshCommand {
            template: self.template()?,
            connect_timeout,
        })
    }

    fn template(&self) -> Result<CommandTemplate, InvalidConfig> {
        let host = &self.host;
        let options = Options(&self.options);
        let mut paths = Paths::new(self.base.as_deref(), self.working_directory.as_deref())?;
        let config = if matches!(self.config, SshConfigFile::Isolated) {
            ConfigSource::Isolated
        } else {
            ConfigSource::Files
        };
        let mut args = Vec::new();
        match &self.config {
            SshConfigFile::Isolated => args.extend(["-F", "none"].map(OsString::from)),
            SshConfigFile::User => {}
            SshConfigFile::File(path) => {
                let path = paths.absolute(path, Setting::ConfigFile)?;
                let path = readable(path, Setting::ConfigFile)?.0;
                args.extend([OsString::from("-F"), path.as_ref().into()]);
            }
        }
        // Options in front win, so these hold against everything after them. That
        // goes for `-p` and `-l` too, which an earlier `-o Port` or `-o User`
        // would silently replace.
        let mut fixed = vec![TIMEOUT, RejectedOption::LogVerbose.name()];
        if let Some(port) = self.port {
            fixed.push("Port");
            let port = port.get();
            args.extend([OsString::from("-p"), OsString::from(port.to_string())]);
        }
        if let Some(User(user)) = self.remote_user() {
            fixed.push("User");
            args.extend(["-l", user].map(OsString::from));
        }
        let mut set = |name: &'static str, value: &str| {
            // IdentityFile accumulates even with Auth::Key.
            if !OptionName::accumulates(name) {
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
        set(RejectedOption::PermitRemoteOpen.name(), "none");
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
        if RejectedOption::StdinNull.applies(config) {
            set("RemoteCommand", "none");
            set(RejectedOption::StdinNull.name(), "no");
            set("ForkAfterAuthentication", "no");
        }
        if let Some(path) = &self.known_hosts {
            let setting = Setting::KnownHosts;
            let mut path = paths.absolute(path, setting)?;
            if self.host_key_policy == HostKeyPolicy::Strict {
                path = readable(path, setting)?.0;
            }
            let word = quote(path.as_ref(), setting)?;
            if self.host_key_policy == HostKeyPolicy::AcceptNew {
                let file = path.as_ref();
                match file.symlink_metadata() {
                    Ok(_) => {
                        readable(path, setting)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        let parent = file
                            .parent()
                            .ok_or_else(|| InvalidConfig::new(setting, SettingFault::NotAFile))?;
                        if !parent
                            .metadata()
                            .map_err(|e| InvalidConfig::unreadable(setting, e))?
                            .is_dir()
                        {
                            return Err(InvalidConfig::new(setting, SettingFault::NotAFile));
                        }
                    }
                    Err(e) => return Err(InvalidConfig::unreadable(setting, e)),
                }
            }
            set("UserKnownHostsFile", &word.0);
            set("GlobalKnownHostsFile", null_device());
            set("KnownHostsCommand", "none");
        }

        let askpass = self.authentication(host, options, &mut paths, config, &mut set)?;
        set(
            "BatchMode",
            if matches!(askpass, PromptPlan::Off) {
                "yes"
            } else {
                "no"
            },
        );
        for (index, (name, value)) in options.0.iter().enumerate() {
            if fixed.iter().any(|key| name.matches(key)) {
                return Err(InvalidConfig::new(
                    Setting::OptionName(crate::model::OptionIndex::new(index)),
                    SettingFault::AlreadySet,
                ));
            }
            args.extend([
                OsString::from("-o"),
                OsString::from(format!("{}={value}", name.0)),
            ]);
        }

        args.extend(["-s", "--", host.raw.as_str(), "sftp"].map(OsString::from));
        let parent = self.variables()?;
        let program = paths.resolve_program(self.program.as_deref(), parent.get("PATH"))?;
        let environment = if config == ConfigSource::Isolated {
            self.isolated_environment(&parent)
        } else {
            parent
        };
        Ok(CommandTemplate {
            working_directory: self.working_directory.clone(),
            program,
            program_choice: if self.program.is_none() {
                crate::ssh::ProgramChoice::DefaultSsh
            } else {
                crate::ssh::ProgramChoice::Configured
            },
            args,
            environment,
            askpass,
            config,
            host_key_policy: self.host_key_policy,
        })
    }

    /// In isolated mode, also inherit this trusted parent variable when present.
    /// Validation snapshots its value. Variables can control program loading or
    /// expose credentials to subprocesses. Use portable ASCII identifiers.
    pub fn inherit_env(mut self, name: impl Into<String>) -> Result<Self, InvalidConfig> {
        let name = name.into();
        if name.is_empty()
            || name.as_bytes()[0].is_ascii_digit()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(InvalidConfig::new(
                Setting::EnvironmentName(crate::model::EnvironmentIndex::new(self.extra_env.len())),
                SettingFault::InvalidIdentifier,
            ));
        }
        self.extra_env.push(Inherited(name));
        Ok(self)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the process snapshot is the default input at preparation"
    )]
    fn variables(&self) -> Result<Variables, InvalidConfig> {
        match &self.environment {
            Some(vars) => Ok(vars.clone()),
            None => Variables::checked(std::env::vars_os()),
        }
    }

    fn isolated_environment(&self, vars: &Variables) -> Variables {
        let agent = matches!(self.auth, Auth::Default).then_some("SSH_AUTH_SOCK");
        Variables(
            ISOLATED_ENVIRONMENT
                .iter()
                .copied()
                .chain(agent)
                .chain(self.extra_env.iter().map(|name| name.0.as_str()))
                .filter_map(|name| vars.get(name).map(|value| (name.into(), value.to_owned())))
                .collect(),
        )
    }
}
mod authentication;
use authentication::PromptPlan;
#[cfg(test)]
use authentication::{asked_host, passphrase_prompts};

mod resolution;
use resolution::*;

fn required(setting: Setting, by: RequiredBy) -> InvalidConfig {
    InvalidConfig::new(setting, SettingFault::Required(by))
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// `ssh` also takes `user@host` and `ssh://` here. Neither gets through.
#[derive(Clone)]
struct Host {
    raw: String,
    v6: Option<(Ipv6Addr, Option<String>)>,
}
fn check_host(host: &str) -> Result<Host, InvalidConfig> {
    if host.is_empty() {
        return Err(InvalidConfig::new(Setting::Host, SettingFault::Empty));
    }
    let bad = || InvalidConfig::new(Setting::Host, SettingFault::NotAHost);
    if host.contains(':') {
        let (address, scope) = host
            .split_once('%')
            .map_or((host, None), |(a, s)| (a, Some(s)));
        if scope.is_some_and(|s| {
            s.is_empty()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        }) {
            return Err(bad());
        }
        return Ok(Host {
            raw: host.into(),
            v6: Some((
                address.parse().map_err(|_| bad())?,
                scope.map(str::to_owned),
            )),
        });
    }
    let valid = host.len() <= crate::limits::HOST_BYTES
        && host.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !host.contains("..");
    if valid {
        Ok(Host {
            raw: host.into(),
            v6: None,
        })
    } else {
        Err(InvalidConfig::new(Setting::Host, SettingFault::NotAHost))
    }
}

/// Enforce the shell syntax restrictions even with older ssh clients.
fn check_user(user: &str) -> Result<User, InvalidConfig> {
    let bad = |c: char| c.is_control() || "'`\";&<>|(){}$*?[]".contains(c);
    if user.is_empty() {
        return Err(InvalidConfig::new(Setting::User, SettingFault::Empty));
    }
    if user.starts_with('-') || user.ends_with('\\') || user.contains(bad) || user.contains(" -") {
        return Err(InvalidConfig::new(Setting::User, SettingFault::UnsafeText));
    }
    Ok(User(user.into()))
}

#[cfg(test)]
mod tests;
