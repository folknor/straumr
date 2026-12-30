#[cfg(test)]
pub(crate) const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];

pub(crate) mod blocking;
#[cfg(feature = "tokio")]
pub mod tokio;

use crate::ssh::SshLaunch;
use crate::{Error, Expired, Failure, SessionTimeout};
use std::process::Command;
use straumr_time::Deadline;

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
    Error::TimedOut {
        limit: Expired::Connect(timeout),
        failure: session.map_or_else(Failure::default, Failure::of),
    }
}

/// Owns the one terminal report until the transport passes to the client.
/// Dropping a pending Tokio launch also ends the attempt.
struct Attempt {
    id: crate::session::SessionId,
    deadline: Deadline,
    reason: Option<straumr_diagnostics::SftpEnd>,
}

impl Attempt {
    /// Settings resolution spends the connect budget without taking a number.
    fn new(deadline: Deadline) -> Self {
        Self {
            id: crate::session::next_id(),
            deadline,
            reason: Some(straumr_diagnostics::SftpEnd::Dropped),
        }
    }

    fn handoff(mut self) -> (crate::session::SessionId, Deadline) {
        self.reason = None;
        (self.id, self.deadline)
    }

    fn ready<T>(mut self, setup: crate::Result<T>) -> crate::Result<(T, Deadline)> {
        match setup {
            Ok(value) => Ok((value, self.handoff().1)),
            Err(error) => {
                self.reason = Some(match &error {
                    Error::TimedOut { limit, .. } => {
                        straumr_diagnostics::SftpEnd::TimedOut(limit.kind())
                    }
                    _ => straumr_diagnostics::SftpEnd::Local,
                });
                Err(error.in_session(self.id))
            }
        }
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if let Some(reason) = self.reason {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpEnded {
                session: self.id,
                reason
            });
        }
    }
}
