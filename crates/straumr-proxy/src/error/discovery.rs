//! Settings, discovery and lookup report the cause at the layer that failed.
use super::{
    FileFailure, InvalidInput, LookupError, NativeSettingsFailure, PacFailureCause, PacUnreachable,
    Says, SettingsProgramFailure, WorkerFailure, script::WINHTTP_FOUND_NO_SCRIPT,
};
#[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
use super::{PacFetchFailure, WpadFailure};
#[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
use crate::model::DiscoveryStage;
use crate::model::{
    DiscoveryCause, ProxyLookupFailure as Lookup, ProxySettingsFailure as Failure,
    ProxySettingsOrigin,
};
use crate::routing::Origin;
use std::io;
use straumr_host::failure::io_code;

impl LookupError {
    /// The one judgement of a failed lookup. The HTTP client goes by it as well.
    pub(crate) fn cause(&self) -> Lookup {
        let this = self.unshared();
        // Whichever of its steps it was: nothing is known to be wrong with what it wanted to read.
        match this.says() {
            Says::Full => return Lookup::Capacity,
            Says::Host => return Lookup::Host,
            Says::Source | Says::Time | Says::Here => {}
        }
        match this {
            Self::Invalid(InvalidInput::EmptyRouteList) => Lookup::EmptyRoutes,
            Self::Invalid(
                InvalidInput::TargetScheme
                | InvalidInput::TargetHost
                | InvalidInput::TargetPort
                | InvalidInput::TargetUrl,
            ) => Lookup::InvalidTarget,
            Self::Invalid(
                InvalidInput::ProxyPort
                | InvalidInput::ProxyHost
                | InvalidInput::ProxyLogin
                | InvalidInput::ProxyScheme
                | InvalidInput::SocksCredentials
                | InvalidInput::HelperVariable
                | InvalidInput::HelperPath
                | InvalidInput::ConflictingLogin
                | InvalidInput::DuplicateProxyAuthorization
                | InvalidInput::LoginHeaders,
            )
            | Self::InvalidConnect(_)
            | Self::Unsupported(_)
            | Self::InvalidSystemSettings(_) => Lookup::InvalidSettings,
            Self::InvalidEnvironment(_) => Lookup::InvalidEnvironment,
            Self::NamedSearch => Lookup::Internal,
            Self::LookupCapacity => Lookup::Capacity,
            Self::SystemRead(_)
            | Self::SettingsThread(_)
            | Self::SettingsProgram { .. }
            | Self::KdeSettings { .. }
            | Self::MacOsSettings(_)
            | Self::WinHttpSettings(_)
            | Self::Io(_) => Lookup::SettingsRead,
            Self::MissingEngine => Lookup::MissingEngine,
            Self::Script(_) => Lookup::PacEvaluation,
            Self::PacLookup { cause, .. } => match &**cause {
                PacFailureCause::Discovery(_) => Lookup::PacDiscovery,
                PacFailureCause::Fetch(_) | PacFailureCause::Unreachable(_) => Lookup::PacFetch,
                PacFailureCause::Native(_) => Lookup::PacNative,
                PacFailureCause::Evaluate(_) => Lookup::PacEvaluation,
            },
        }
    }
}

impl LookupError {
    /// Whose settings could not be read, and why.
    pub fn settings_summary(&self) -> (ProxySettingsOrigin, Failure) {
        let (origin, cause) = match self.unshared() {
            Self::SettingsProgram { program, cause } => (program.origin(), of_program(cause)),
            Self::KdeSettings { cause, .. } => (Origin::Kde, of_file(cause)),
            Self::MacOsSettings(cause) => (Origin::MacOs, of_native(cause)),
            Self::WinHttpSettings(cause) => (Origin::Windows, of_native(cause)),
            Self::InvalidSystemSettings(problem) => {
                let cause = match problem.cause {
                    crate::routing::SettingCause::Encoding => Failure::Unreadable,
                    crate::routing::SettingCause::Malformed
                    | crate::routing::SettingCause::Invalid(_)
                    | crate::routing::SettingCause::Unsupported(_) => Failure::Other,
                };
                (problem.origin, cause)
            }
            Self::Io(e) => (Origin::Application, Failure::Io(io_code(e))),
            Self::SettingsThread(e) => (Origin::Application, Failure::WorkerStart(io_code(e))),
            Self::LookupCapacity => (Origin::Application, Failure::ReaderCapacity),
            Self::Invalid(_)
            | Self::InvalidConnect(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::NamedSearch
            | Self::Script(_)
            | Self::PacLookup { .. }
            | Self::SystemRead(_)
            | Self::MissingEngine => (Origin::Application, Failure::Other),
        };
        (origin.into(), cause)
    }
}
fn of_program(cause: &SettingsProgramFailure) -> Failure {
    use SettingsProgramFailure as Program;
    match cause {
        Program::Environment(_) => Failure::Io(io::ErrorKind::InvalidInput.into()),
        Program::Vanished { code, .. } => Failure::Exit(Some(*code)),
        Program::Spawn(e) => Failure::Spawn(io_code(e)),
        Program::Worker(why) => of_worker(why),
        Program::MissingOutput => Failure::Io(io::ErrorKind::BrokenPipe.into()),
        Program::ReadOutput(e) | Program::Wait(e) => Failure::Io(io_code(e)),
        Program::Reaped(e) => Failure::Reaped(io_code(e)),
        Program::Deadline => Failure::Deadline,
        Program::OutputLimit => Failure::TooLong,
        Program::InvalidUtf8 => Failure::Unreadable,
        Program::Exit(code) => Failure::Exit(*code),
    }
}
fn of_file(cause: &FileFailure) -> Failure {
    match cause {
        FileFailure::Open(e) | FileFailure::Read(e) => Failure::Io(io_code(e)),
        FileFailure::Worker(why) => of_worker(why),
        FileFailure::Deadline => Failure::Deadline,
        FileFailure::TooLong => Failure::TooLong,
        FileFailure::InvalidUtf8 => Failure::Unreadable,
    }
}
fn of_native(cause: &NativeSettingsFailure) -> Failure {
    match cause {
        NativeSettingsFailure::Store(status) => Failure::System(*status),
        NativeSettingsFailure::Unreadable => Failure::Unreadable,
        NativeSettingsFailure::CoreFoundationCopy => Failure::CoreFoundationCopy,
        NativeSettingsFailure::Deadline => Failure::Deadline,
        NativeSettingsFailure::Worker(why) => of_worker(why),
    }
}
fn of_worker(why: &WorkerFailure) -> Failure {
    match why {
        WorkerFailure::Capacity => Failure::ReaderCapacity,
        WorkerFailure::Stopped => Failure::Stopped,
        WorkerFailure::Start(e) => Failure::WorkerStart(io_code(e)),
    }
}

impl PacUnreachable {
    pub(crate) fn diagnostic(&self) -> DiscoveryCause {
        match self {
            #[cfg(feature = "pac")]
            crate::error::PacUnreachable::Http(_) => DiscoveryCause::Unreachable,
            // Only a search ends so, and on most networks each does. It is no warning.
            crate::error::PacUnreachable::WinHttp(WINHTTP_FOUND_NO_SCRIPT) => DiscoveryCause::Empty,
            crate::error::PacUnreachable::WinHttp(_) => DiscoveryCause::WinHttp,
            crate::error::PacUnreachable::CfNetwork { .. } => DiscoveryCause::CfNetwork,
        }
    }
}
// Only the portable search names a candidate.
#[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
impl PacFailureCause {
    pub(crate) fn diagnostic(&self, at: DiscoveryStage) -> (DiscoveryStage, DiscoveryCause) {
        use DiscoveryCause as Why;
        use DiscoveryStage as Stage;
        use PacFetchFailure as Fetch;
        let why = match self {
            Self::Discovery(input) => {
                return (
                    match input {
                        WpadFailure::Hostname(_) => Stage::Hostname,
                        WpadFailure::Domain { .. } => Stage::Domain,
                        WpadFailure::Lease(_) => Stage::LeaseRead,
                    },
                    Why::Input,
                );
            }
            Self::Fetch(fetch) => match fetch {
                Fetch::Location => Why::Location,
                Fetch::Deadline => Why::Deadline,
                Fetch::File(_) => Why::File,
                Fetch::Status(code) => Why::Status(crate::model::HttpStatusCode(code.as_u16())),
                Fetch::Redirect { .. } => Why::Redirect,
                Fetch::ContentCoding | Fetch::TooLong => Why::Content,
                Fetch::Http(_) => Why::Http,
            },
            Self::Native(_) => Why::Native,
            Self::Evaluate(_) => Why::Evaluation,
            Self::Unreachable(why) => why.diagnostic(),
        };
        (at, why)
    }
}
