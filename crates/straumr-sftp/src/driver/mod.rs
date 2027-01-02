//! What moves the bytes of a session, with threads or on a Tokio runtime.

/// What the simplest server answers the opening message with.
#[cfg(test)]
pub(crate) const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];

/// A session that is ready, with the account of its writer.
#[cfg(test)]
fn opened() -> (crate::session::Session, crate::session::OutputLog) {
    let mut session = crate::session::Session::new();
    session.take_output();
    let mut log = session.output_log().unwrap();
    session.receive_at(&mut &*VERSION, &log.arrival()).unwrap();
    assert!(session.is_ready());
    (session, log)
}

pub(crate) mod blocking;
mod packet;
mod subsystem;
#[cfg(feature = "tokio")]
pub mod tokio;

use crate::client::{Error, Expired};
use crate::process::Failure;
use crate::settings::SessionTimeout;
use crate::ssh::SshLaunch;
use std::process::Command;

enum Launch {
    Ssh(SshLaunch),
    Custom(Command, Option<std::fs::File>),
}

/// A command that can be started as it is.
struct Program {
    command: Command,
    diagnostics: crate::process::Stderr<crate::ssh::login::Plan>,
    program_choice: crate::ssh::ProgramChoice,
}

impl Launch {
    /// Resolve settings before either driver begins a transport attempt.
    fn resolve(
        config: &crate::ssh::SshConfig,
        timeout: SessionTimeout,
    ) -> crate::client::Result<Self> {
        Ok(Self::Ssh(config.command(timeout)?.launch()))
    }

    fn prepare(self) -> Program {
        let (mut command, stderr, program_choice, login) = match self {
            Self::Ssh(plan) => (plan.command, None, plan.program_choice, Some(plan.login)),
            Self::Custom(command, stderr) => {
                (command, stderr, crate::ssh::ProgramChoice::Configured, None)
            }
        };
        let diagnostics = if stderr.is_none() {
            crate::process::Stderr::Collect(login)
        } else {
            crate::process::Stderr::Redirected
        };
        crate::process::prepare_process(&mut command, stderr);
        Program {
            command,
            diagnostics,
            program_choice,
        }
    }
}

fn connect_expired(
    session: Option<straumr_base::ids::SessionId>,
    timeout: SessionTimeout,
) -> Error {
    Expired::Connect(timeout).error(session.map_or_else(Failure::default, Failure::of))
}
