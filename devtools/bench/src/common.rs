//! Common workload result, options and observer policy.
use std::time::Duration;
/// What detected the failure. Workload failures need investigation before
/// attributing them to the measured crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Class {
    Usage = 2,
    Unavailable,
    Fixture,
    Peer,
    Void,
    Workload,
    Defect,
}
impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Self::Usage => "usage",
            Self::Unavailable => "unavailable",
            Self::Fixture => "fixture",
            Self::Peer => "peer",
            Self::Void => "void",
            Self::Workload => "workload",
            Self::Defect => "defect",
        }
    }
    pub fn error(self, message: impl std::fmt::Display) -> Failure {
        Failure {
            class: self,
            detail: message.to_string(),
        }
    }
}
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Failure {
    pub class: Class,
    detail: String,
}
impl Failure {
    pub fn at(mut self, class: Class) -> Self {
        if self.class == Class::Workload {
            self.class = class;
        }
        self
    }
    pub fn exit(self, peer: bool) -> std::process::ExitCode {
        self.print(peer).into()
    }
    /// A failed participant can strand every other worker at a barrier.
    pub fn terminate(self, peer: bool) -> ! {
        std::process::exit(i32::from(self.print(peer)))
    }
    #[expect(
        clippy::print_stderr,
        reason = "report the bench failure to the runner"
    )]
    fn print(self, peer: bool) -> u8 {
        let prefix = if peer { "peer-error" } else { "error" };
        eprintln!(
            "{prefix}[{}]: {}",
            self.class.name(),
            self.detail.escape_debug()
        );
        self.class as u8
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.detail.fmt(f)
    }
}
impl std::error::Error for Failure {}
impl From<String> for Failure {
    fn from(detail: String) -> Self {
        Self {
            class: Class::Workload,
            detail,
        }
    }
}
impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self::from(message.to_owned())
    }
}

/// An instrument's result.
pub type Outcome = Result<(), Failure>;

/// Keep a real timer armed beyond setup, observation and shutdown. Disabling
/// the timer changes the work done by the driver.
pub const DISTANT: Duration = Duration::from_hours(24);

pub use crate::command::Args;

pub use crate::figure::{Origin, Report, Unit};

/// Fails if some dependency has turned the observer on by itself. Every other bench would
/// then time what the crates gather for it, which an application does not have.
pub fn check_observer() -> Outcome {
    if straumr_diagnostics::REPORTING == cfg!(feature = "observer") {
        return Ok(());
    }
    Err(
        "straumr-diagnostics has an observer, and this build did not ask for one"
            .to_owned()
            .into(),
    )
}

/// Fails in a build that cannot count events, so that no figure is without them.
pub fn needs_observer() -> Outcome {
    if cfg!(feature = "observer") {
        return Ok(());
    }
    Err(
        "this bench counts events, which needs the feature `observer`"
            .to_owned()
            .into(),
    )
}

/// Has `observer` hear every event of this process from now on.
#[cfg(feature = "observer")]
pub fn observe(observer: fn(straumr_diagnostics::EventRef<'_>)) -> Outcome {
    straumr_diagnostics::set_observer(observer)
        .map_err(|_| "there is an observer already".to_owned().into())
}

/// Fails, see [`needs_observer`].
#[cfg(not(feature = "observer"))]
pub fn observe(_observer: fn(straumr_diagnostics::EventRef<'_>)) -> Outcome {
    needs_observer()
}

/// Milliseconds with three decimals.
pub fn millis(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}
