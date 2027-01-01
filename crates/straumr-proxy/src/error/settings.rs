//! Failures reading settings from desktop and native providers.
use super::{InvalidInput, Says, WorkerFailure};
use std::{fmt, io};
use straumr_host::failure::exhausted;
/// A program of the system that knows its proxy settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SettingsHelper {
    Gsettings,
    Nmcli,
}
impl SettingsHelper {
    pub(crate) const LEASE: Self = Self::Nmcli;
    pub(crate) fn origin(self) -> crate::routing::Origin {
        match self {
            Self::Gsettings => crate::routing::Origin::Gnome,
            Self::Nmcli => crate::routing::Origin::NetworkManager,
        }
    }
    pub(crate) fn command(self) -> &'static str {
        match self {
            Self::Gsettings => "gsettings",
            Self::Nmcli => "nmcli",
        }
    }
}

impl fmt::Display for SettingsHelper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.command())
    }
}

/// Why a system proxy helper did not provide settings.
#[non_exhaustive]
pub enum SettingsProgramFailure {
    /// The captured environment cannot be used to find a helper.
    Environment(InvalidInput),
    /// The profile disappeared between enumeration and a settings query.
    Vanished {
        helper: crate::model::HelperInvocation,
        pid: straumr_host::process::ProcessId,
        code: i32,
    },
    Spawn(io::Error),
    /// That of the thread that ran it, or of one more that it needed. Too many others are
    /// also programs whose output is not over yet.
    Worker(WorkerFailure),
    MissingOutput,
    ReadOutput(io::Error),
    Wait(io::Error),
    /// It has ended and nobody can say how, so what it printed is not used. An application
    /// that ignores `SIGCHLD` never learns it, and one that reaps every child can be faster
    /// than this crate.
    Reaped(io::Error),
    Deadline,
    OutputLimit,
    InvalidUtf8,
    /// It ended with this exit code, or by a signal if there is none.
    Exit(Option<i32>),
}

impl SettingsProgramFailure {
    pub(super) fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(error)
            | Self::ReadOutput(error)
            | Self::Wait(error)
            | Self::Reaped(error) => Some(error),
            Self::Worker(why) => why.source(),
            Self::Environment(_)
            | Self::Vanished { .. }
            | Self::MissingOutput
            | Self::Deadline
            | Self::OutputLimit
            | Self::InvalidUtf8
            | Self::Exit(_) => None,
        }
    }

    pub(crate) fn says(&self) -> Says {
        match self {
            Self::Worker(why) => why.says(),
            Self::Environment(_) => Says::Here,
            Self::Spawn(e) if straumr_host::failure::spawn_exhausted(e) => Says::Host,
            Self::ReadOutput(e) | Self::Wait(e) if exhausted(e) => Says::Host,
            Self::Deadline => Says::Time,
            Self::Spawn(_)
            | Self::MissingOutput
            | Self::ReadOutput(_)
            | Self::Wait(_)
            // It is a matter of the application, which mostly does the same to the next one.
            | Self::Reaped(_)
            | Self::OutputLimit
            | Self::InvalidUtf8
            | Self::Vanished { .. }
            | Self::Exit(_) => Says::Source,
        }
    }
}

impl fmt::Debug for SettingsProgramFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Environment(reason) => {
                return f.debug_tuple("Environment").field(reason).finish();
            }
            Self::Vanished { code, .. } => return f.debug_tuple("Vanished").field(code).finish(),
            Self::Spawn(e) => {
                return f
                    .debug_tuple("Spawn")
                    .field(&straumr_base::Shown::new(e))
                    .finish();
            }
            Self::Worker(why) => return f.debug_tuple("Worker").field(why).finish(),
            Self::Exit(code) => return f.debug_tuple("Exit").field(code).finish(),
            Self::MissingOutput => "MissingOutput",
            Self::ReadOutput(e) => {
                return f
                    .debug_tuple("ReadOutput")
                    .field(&straumr_base::Shown::new(e))
                    .finish();
            }
            Self::Wait(e) => {
                return f
                    .debug_tuple("Wait")
                    .field(&straumr_base::Shown::new(e))
                    .finish();
            }
            Self::Reaped(e) => {
                return f
                    .debug_tuple("Reaped")
                    .field(&straumr_base::Shown::new(e))
                    .finish();
            }
            Self::Deadline => "Deadline",
            Self::OutputLimit => "OutputLimit",
            Self::InvalidUtf8 => "InvalidUtf8",
        })
    }
}

impl fmt::Display for SettingsProgramFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Environment(InvalidInput::HelperPath) => "no absolute directory in PATH for settings helpers",
            Self::Environment(reason) => return write!(f, "invalid {reason}"),
            Self::Vanished { code, .. } => return write!(f, "profile vanished (exit code {code})"),
            Self::Spawn(_) => "could not start",
            Self::Worker(why) => return why.fmt(f),
            Self::MissingOutput => "missing standard output pipe",
            Self::ReadOutput(_) => "could not read output",
            Self::Wait(_) => "could not wait for exit",
            Self::Reaped(_) => {
                "its exit status is lost, as where the application ignores SIGCHLD or reaps every child"
            }
            Self::Deadline => "did not finish within the deadline",
            Self::OutputLimit => "output limit exceeded",
            Self::InvalidUtf8 => "output is not UTF-8",
            Self::Exit(Some(code)) => return write!(f, "failed with exit code {code}"),
            Self::Exit(None) => "was ended by a signal",
        })
    }
}

/// Why a native settings query failed.
#[non_exhaustive]
pub enum NativeSettingsFailure {
    /// They could not be asked for, with the status of `SCError` or WinHTTP.
    Store(i64),
    /// What it gave cannot be read.
    Unreadable,
    /// A text could not be copied to or from Core Foundation, most likely for want of memory.
    CoreFoundationCopy,
    /// The time for the lookup was over.
    Deadline,
    /// That of the thread that read them.
    Worker(WorkerFailure),
}
impl NativeSettingsFailure {
    pub(super) fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Worker(why) => why.source(),
            Self::Store(_) | Self::Unreadable | Self::CoreFoundationCopy | Self::Deadline => None,
        }
    }

    pub(crate) fn says(&self) -> Says {
        match self {
            Self::Worker(why) => why.says(),
            Self::Deadline => Says::Time,
            Self::CoreFoundationCopy => Says::Host,
            Self::Store(_) | Self::Unreadable => Says::Source,
        }
    }
}
impl fmt::Debug for NativeSettingsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Store(code) => return f.debug_tuple("Store").field(code).finish(),
            Self::Worker(why) => return f.debug_tuple("Worker").field(why).finish(),
            Self::Unreadable => "Unreadable",
            Self::CoreFoundationCopy => "CoreFoundationCopy",
            Self::Deadline => "Deadline",
        })
    }
}
impl fmt::Display for NativeSettingsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Store(status) => {
                return write!(f, "could not be asked for (status {status})");
            }
            Self::Unreadable => "cannot be read",
            Self::CoreFoundationCopy => "could not be copied to or from Core Foundation",
            Self::Deadline => "were not read within the deadline",
            Self::Worker(why) => return why.fmt(f),
        })
    }
}

impl fmt::Display for crate::routing::SystemProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::routing::{Origin, SettingCause, SettingField};

        f.write_str(match self.origin {
            Origin::Windows => "Windows Internet Options",
            Origin::MacOs => "macOS",
            Origin::Gnome => "GNOME",
            Origin::Kde => "KDE",
            Origin::NetworkManager => "NetworkManager",
            Origin::Application => "application",
        })?;
        match self.field {
            SettingField::Source => f.write_str(", settings source")?,
            SettingField::Pac => f.write_str(", PAC script")?,
            SettingField::Slot(slot) => write!(f, ", {} proxy", slot.field())?,
        }
        if let Some(index) = self.index {
            write!(f, " at index {}", index.0)?;
        }
        match self.cause {
            SettingCause::Encoding => f.write_str(", invalid text encoding"),
            SettingCause::Malformed => f.write_str(", malformed setting"),
            SettingCause::Invalid(input) => write!(f, ", invalid {input}"),
            SettingCause::Unsupported(feature) => write!(f, ", unsupported {feature}"),
        }
    }
}

/// Where the KDE file came from, without disclosing a path. Shared
/// ordinals count from zero in the original XDG_CONFIG_DIRS order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesktopRoot {
    DefaultShared,
    Shared(usize),
    ConfigHome,
    Home,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesktopIssue {
    InvalidDesktopEncoding,
    Relative(DesktopRoot),
    MissingUserRoot,
}

impl fmt::Display for DesktopRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DefaultShared => f.write_str("default shared configuration"),
            Self::Shared(index) => write!(f, "XDG_CONFIG_DIRS entry at index {index}"),
            Self::ConfigHome => f.write_str("XDG_CONFIG_HOME"),
            Self::Home => f.write_str("HOME"),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn again_is_a_host_shortage_only_on_spawn() {
        use SettingsProgramFailure as Program;
        use std::io::Read;
        // Obtain the platform's EAGAIN without exhausting processes.
        let (mut input, _writer) = std::os::unix::net::UnixStream::pair().unwrap();
        input.set_nonblocking(true).unwrap();
        let mut again = || input.read(&mut [0]).unwrap_err();
        assert_eq!(Program::Spawn(again()).says(), Says::Host);
        assert_eq!(Program::ReadOutput(again()).says(), Says::Source);
        assert_eq!(Program::Wait(again()).says(), Says::Source);
    }
}
