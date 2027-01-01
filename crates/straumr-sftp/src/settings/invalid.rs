//! Which setting cannot be used, and why.

use std::{fmt, io};

use crate::cause::IoCause;
use crate::local::LocalPathFault;

/// The setting that an [`InvalidConfig`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Setting {
    /// The monotonic session clock.
    Clock,
    /// The host.
    Host,
    /// The port.
    Port,
    /// The remote user name.
    User,
    /// The password.
    Password,
    /// The passphrase of the private key.
    Passphrase,
    /// The path of the private key.
    PrivateKey,
    /// The path of the known hosts file.
    KnownHosts,
    /// The path of the `ssh` configuration file.
    ConfigFile,
    /// The `ssh` program.
    Program,
    /// The askpass program.
    Askpass,
    /// The name of an extra option, by its position, counting from 0.
    OptionName(crate::model::OptionIndex),
    /// Index of an additional inherited variable.
    EnvironmentName(crate::model::EnvironmentIndex),
    /// Index in the supplied environment.
    EnvironmentEntry(crate::model::EnvironmentIndex),
    /// Directory for relative SSH settings.
    BaseDirectory,
    /// Working directory of the child.
    WorkingDirectory,
    /// The value of an extra option, by its position, counting from 0.
    OptionValue(crate::model::OptionIndex),
    /// A session timeout.
    Timeout,
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Clock => "the session clock",
            Self::Host => "the host",
            Self::Port => "the port",
            Self::User => "the user name",
            Self::Password => "the password",
            Self::Passphrase => "the passphrase",
            Self::PrivateKey => "the private key file",
            Self::KnownHosts => "the known hosts file",
            Self::ConfigFile => "the configuration file",
            Self::Program => "the SSH program",
            Self::Askpass => "the askpass program",
            Self::WorkingDirectory => "child working directory",
            Self::BaseDirectory => "the SSH settings directory",
            Self::EnvironmentEntry(index) => return write!(f, "environment entry #{index}"),
            Self::EnvironmentName(index) => return write!(f, "environment variable #{index}"),
            Self::OptionName(index) => return write!(f, "the name of extra option #{index}"),
            Self::OptionValue(index) => return write!(f, "the value of extra option #{index}"),
            Self::Timeout => "the timeout",
        })
    }
}

/// The rule that a setting broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingFault {
    /// A blocking call would prevent this clock from advancing.
    BlockingClock,
    /// It is empty.
    Empty,
    /// It is neither a host name nor an address. A URL, `user@host` and
    /// `host:port` are not accepted.
    NotAHost,
    /// It starts with `-`, ends with a backslash, or holds a character that
    /// `ssh` refuses in a user name.
    UnsafeText,
    /// It holds something other than ASCII letters and digits.
    NotAlphanumeric,
    /// Expected an ASCII identifier.
    InvalidIdentifier,
    /// An empty variable name, an equals sign in it, or a NUL in either part.
    InvalidEnvironment,
    /// A base directory must be absolute. Drive-relative paths are unsupported.
    RelativePath,
    /// The path has a name that the system would change, or is in a namespace without
    /// ordinary files. This is found on Windows only.
    Reinterpreted,
    /// It holds a line break or a NUL.
    LineBreakOrNul,
    /// It has more than `max` bytes.
    TooLong {
        /// The most bytes there can be.
        max: crate::model::ByteCount,
    },
    /// The number is zero or beyond its limit.
    OutOfRange,
    /// The command already fixes this option.
    AlreadySet,
    /// The path is not UTF-8.
    NotUtf8,
    /// The path holds a control character or `${`, which `ssh` would expand.
    UnquotablePath,
    /// The absolute path has a character across byte 100, where `ssh` cuts its
    /// question for the passphrase.
    CutByPrompt,
    /// The path could not be made absolute. The error has the cause.
    Unresolved,
    /// The file could not be examined or opened. The error has the cause.
    Unreadable,
    /// The path names something other than a regular file, or can name only a directory.
    NotAFile,
    /// The file may not be executed.
    NotExecutable,
    /// The search in `PATH` came to no usable program of this name.
    ProgramNotFound,
    /// It is not set, and something else needs it.
    Required(RequiredBy),
}

impl fmt::Display for SettingFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "is empty",
            Self::BlockingClock => "requires a running executor",
            Self::NotAHost => "is not a host name or address",
            Self::UnsafeText => "is not one that ssh accepts",
            Self::InvalidEnvironment => "has an empty name, an equals sign in the name, or a NUL",
            Self::RelativePath => "requires an absolute path",
            Self::Reinterpreted => "has a path that the system takes for another one",
            Self::InvalidIdentifier => "is not an ASCII identifier",
            Self::NotAlphanumeric => "holds more than ASCII letters and digits",
            Self::LineBreakOrNul => "holds a line break or a NUL",
            Self::TooLong { max } => return write!(f, "has more than {max} bytes"),
            Self::AlreadySet => "is already set by the SFTP command",
            Self::OutOfRange => "is out of range",
            Self::NotUtf8 => "has a path that is not UTF-8",
            Self::UnquotablePath => "has a path with a control character or \"${\"",
            Self::CutByPrompt => {
                return write!(
                    f,
                    "has a path with a character across byte {}",
                    crate::limits::PROMPT_BYTES
                );
            }
            Self::Unresolved => "has a path that cannot be made absolute",
            Self::Unreadable => "cannot be read",
            Self::NotAFile => "is not a regular file",
            Self::NotExecutable => "is not executable",
            Self::ProgramNotFound => "was not found in PATH as a usable program",
            Self::Required(by) => return write!(f, "is missing, which {by}"),
        })
    }
}

/// What needs a setting that is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequiredBy {
    /// A secret together with a configuration file, whose commands would see
    /// what the built-in askpass passes on.
    ConfigFile,
    /// A secret where the built-in askpass is not available.
    NoBuiltInAskpass,
    /// A secret together with a `=` in this setting, or for
    /// [`Setting::PrivateKey`] in its absolute path. The built-in askpass
    /// needs a variable with that in its name.
    EqualsSign(Setting),
    /// A secret together with `SendEnv` or `Include` as the name of the extra
    /// option at this position, counting from 0.
    LeakingOption(crate::model::OptionIndex),
    /// A password where this setting, the host or the value of an extra option,
    /// leaves open which host `ssh` names in its question. The built-in askpass answers
    /// only the one that it expects.
    UnforeseenPrompt(Setting),
}

impl fmt::Display for RequiredBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigFile => f.write_str("a secret with a configuration file needs"),
            Self::NoBuiltInAskpass => f.write_str("a secret needs on this system"),
            Self::EqualsSign(Setting::PrivateKey) => {
                f.write_str("a secret needs with \"=\" in the absolute path of the private key")
            }
            Self::EqualsSign(setting) => write!(f, "a secret needs with \"=\" in {setting}"),
            Self::LeakingOption(index) => {
                write!(
                    f,
                    "a secret needs with SendEnv or Include as extra option #{index}"
                )
            }
            Self::UnforeseenPrompt(setting) => {
                write!(f, "a password needs where {setting} leaves its prompt open")
            }
        }
    }
}

/// A setting that cannot be used, and the rule it broke.
///
/// It never holds the value, a path included: a password or a whole URL can
/// end up in any setting by mistake.
#[derive(Clone, Debug)]
pub struct InvalidConfig {
    candidate: Option<Box<(crate::model::CandidateIndex, InvalidConfig)>>,
    setting: Setting,
    fault: SettingFault,
    source: Option<IoCause>,
}

impl InvalidConfig {
    pub(crate) fn record_candidate(
        &mut self,
        index: crate::model::CandidateIndex,
        reason: InvalidConfig,
    ) {
        let absent = |c: &InvalidConfig| {
            c.source
                .as_ref()
                .is_some_and(|e| e.0.kind() == io::ErrorKind::NotFound)
        };
        if self
            .candidate()
            .is_none_or(|(_, old)| absent(old) && !absent(&reason))
        {
            self.candidate = Some(Box::new((index, reason)));
        }
    }

    pub(crate) fn new(setting: Setting, fault: SettingFault) -> Self {
        Self {
            candidate: None,
            setting,
            fault,
            source: None,
        }
    }

    /// A setting with a path that is none of a local file.
    pub(crate) fn misplaced(setting: Setting, fault: LocalPathFault) -> Self {
        let fault = match fault {
            LocalPathFault::Unresolved(source) => {
                return Self {
                    candidate: None,
                    setting,
                    fault: SettingFault::Unresolved,
                    source: Some(source),
                };
            }
            LocalPathFault::Empty => SettingFault::Empty,
            LocalPathFault::Nul => SettingFault::LineBreakOrNul,
            LocalPathFault::RelativeBase | LocalPathFault::DriveRelative => {
                SettingFault::RelativePath
            }
            LocalPathFault::NamesDirectory => SettingFault::NotAFile,
            LocalPathFault::Reinterpreted => SettingFault::Reinterpreted,
        };
        Self::new(setting, fault)
    }

    pub(crate) fn unreadable(setting: Setting, source: io::Error) -> Self {
        Self {
            candidate: None,
            setting,
            fault: SettingFault::Unreadable,
            source: Some(source.into()),
        }
    }

    /// The first PATH or built-in helper candidate that failed for a reason other than absence,
    /// or the first missing candidate if all were missing. No path is retained.
    pub fn candidate(&self) -> Option<(crate::model::CandidateIndex, &Self)> {
        self.candidate
            .as_deref()
            .map(|(index, cause)| (*index, cause))
    }
    /// The setting.
    pub fn setting(&self) -> Setting {
        self.setting
    }

    /// The rule it broke. For [`SettingFault::Unresolved`] and
    /// [`SettingFault::Unreadable`] the source is what the system said.
    pub fn fault(&self) -> SettingFault {
        self.fault
    }
}

impl fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if matches!(self.setting, Setting::Timeout) && self.fault == SettingFault::OutOfRange {
            return write!(
                f,
                "{} must be positive and at most {:?}",
                self.setting,
                crate::limits::MAX_TIMEOUT
            );
        }
        write!(f, "{} {}", self.setting, self.fault)
    }
}

impl std::error::Error for InvalidConfig
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| &**source as _)
    }
}
impl straumr_base::QuotesNobody for InvalidConfig {}
