pub(crate) mod blocking;
#[cfg(feature = "tokio")]
pub mod tokio;

use crate::ssh::SshLaunch;
use crate::{Error, Failure, SessionTimeout, Timeout};
use std::process::Command;

enum Launch {
    Ssh(SshLaunch),
    Custom(Command, Option<std::fs::File>),
}

struct Prepared {
    command: Command,
    collects: bool,
    default_program: bool,
    login: Option<crate::login::Login>,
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

fn connect_expired(session: u64, timeout: SessionTimeout) -> Error {
    Error::TimedOut {
        limit: Timeout::Connect,
        duration: Some(timeout.get()),
        failure: Failure::of(session),
    }
}
