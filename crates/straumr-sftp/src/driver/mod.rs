#[cfg(test)]
pub(crate) const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];

pub(crate) mod blocking;
#[cfg(feature = "tokio")]
pub mod tokio;

use crate::client::Attempt;
use crate::ssh::SshLaunch;
use crate::{Error, Expired, Failure, SessionTimeout};
use std::process::Command;

enum Launch {
    Ssh(SshLaunch),
    Custom(Command, Option<std::fs::File>),
}

struct Prepared {
    command: Command,
    diagnostics: crate::process::Stderr<crate::login::Plan>,
    program_choice: crate::ProgramChoice,
}

impl Launch {
    /// Resolve settings before either driver begins a transport attempt.
    fn resolve(config: &crate::SshConfig, timeout: SessionTimeout) -> crate::Result<Self> {
        Ok(Self::Ssh(config.command(timeout)?.launch()))
    }

    fn prepare(self) -> Prepared {
        let (mut command, stderr, program_choice, login) = match self {
            Self::Ssh(plan) => (plan.command, None, plan.program_choice, Some(plan.login)),
            Self::Custom(command, stderr) => {
                (command, stderr, crate::ProgramChoice::Configured, None)
            }
        };
        let diagnostics = if stderr.is_none() {
            crate::process::Stderr::Collect(login)
        } else {
            crate::process::Stderr::Redirected
        };
        crate::process::prepare_process(&mut command, stderr);
        Prepared {
            command,
            diagnostics,
            program_choice,
        }
    }
}

fn connect_expired(
    session: Option<straumr_diagnostics::SessionId>,
    timeout: SessionTimeout,
) -> Error {
    Expired::Connect(timeout).error(session.map_or_else(Failure::default, Failure::of))
}
