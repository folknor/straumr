#[cfg(test)]
pub(crate) const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];

pub(crate) mod blocking;
#[cfg(feature = "tokio")]
pub mod tokio;

use crate::ssh::SshLaunch;
use crate::{Error, Expired, Failure, SessionTimeout};
use std::process::Command;

enum Launch {
    Ssh(SshLaunch),
    Custom(Command, Option<std::fs::File>),
}

struct Prepared {
    command: Command,
    collects: bool,
    default_program: bool,
    login: Option<crate::login::Plan>,
}

impl Launch {
    fn prepare(self) -> Prepared {
        let (mut command, stderr, default_program, login) = match self {
            Self::Ssh(plan) => (plan.command, None, plan.default_program, Some(plan.login)),
            Self::Custom(command, stderr) => (command, stderr, false, None),
        };
        let collects = stderr.is_none();
        crate::process::prepare_process(&mut command, stderr);
        Prepared {
            command,
            collects,
            default_program,
            login,
        }
    }
}

fn connect_expired(session: straumr_diagnostics::SessionId, timeout: SessionTimeout) -> Error {
    Error::TimedOut {
        limit: Expired::Connect(timeout),
        failure: Failure::of(session),
    }
}

/// Owns the one terminal report until the transport passes to the client.
/// Dropping a pending Tokio launch also ends the attempt.
struct Opening {
    id: crate::session::SessionId,
    reason: Option<straumr_diagnostics::SftpEnd>,
}

impl Opening {
    fn new(id: crate::session::SessionId) -> Self {
        Self {
            id,
            reason: Some(straumr_diagnostics::SftpEnd::Dropped),
        }
    }

    fn ready<T>(mut self, setup: crate::Result<T>) -> crate::Result<T> {
        match setup {
            Ok(value) => {
                self.reason = None;
                Ok(value)
            }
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
impl Drop for Opening {
    fn drop(&mut self) {
        if let Some(reason) = self.reason {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpEnded {
                session: self.id,
                reason
            });
        }
    }
}
